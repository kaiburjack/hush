package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/mail"
	"github.com/HBTGmbH/hush/internal/mail/mailtest"
	"github.com/HBTGmbH/hush/internal/store"
)

// syncBuffer collects slog output from concurrent goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// captureLogs routes the global slog default (every package's logs) to a
// buffer for the test. It replaces process-wide state: its callers must not
// be parallel. Tests that only check this package's log lines use
// testLogger instead.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	buf, l := testLogger(t)
	old := slog.Default()
	slog.SetDefault(l)
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

// testLogger returns a logger (pass it as runOpts.log) that writes to a
// buffer and stderr.
func testLogger(t *testing.T) (*syncBuffer, *slog.Logger) {
	t.Helper()
	buf := &syncBuffer{}
	return buf, slog.New(slog.NewTextHandler(io.MultiWriter(buf, os.Stderr), &slog.HandlerOptions{Level: slog.LevelInfo}))
}

func testOpts() runOpts {
	return runOpts{openStore: func(config.Database) (store.Store, error) { return store.NewMemory(), nil }}
}

// testConfig: loopback, in-memory store, short shutdown budgets.
func testConfig(t *testing.T, timeout, delay, drain time.Duration) config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Addr = "127.0.0.1:0"
	cfg.Database.Driver = "memory"
	cfg.Files.Dir = filepath.Join(t.TempDir(), "files")
	cfg.Audit.Enabled = false
	cfg.HTTP.ShutdownTimeout = config.Duration(timeout)
	cfg.HTTP.ShutdownDelay = config.Duration(delay)
	cfg.HTTP.ShutdownDrain = config.Duration(drain)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

type running struct {
	addr  string
	sigs  chan os.Signal
	done  chan int
	start time.Time
}

// startRun runs runConfig in the background with an injected signal channel.
func startRun(t *testing.T, cfg config.Config, o runOpts) *running {
	t.Helper()
	r := &running{sigs: make(chan os.Signal, 2), done: make(chan int, 1)}
	addr := make(chan string, 1)
	o.sigs = r.sigs
	o.listening = func(a net.Addr) { addr <- a.String() }
	if o.hardExit == nil {
		o.hardExit = func(code int) { t.Errorf("unexpected hard exit %d", code) }
	}
	if o.openStore == nil {
		o.openStore = testOpts().openStore
	}
	go func() { r.done <- runConfig(cfg, o) }()
	select {
	case r.addr = <-addr:
	case code := <-r.done:
		t.Fatalf("run exited early with %d", code)
	case <-time.After(10 * time.Second):
		t.Fatal("server did not start")
	}
	t.Cleanup(func() {
		select {
		case <-r.done:
		default:
			r.signal()
			<-r.done
		}
	})
	return r
}

func (r *running) signal() {
	r.start = time.Now()
	r.sigs <- syscall.SIGTERM
}

func (r *running) wait(t *testing.T, within time.Duration) int {
	t.Helper()
	select {
	case code := <-r.done:
		r.done <- code // for Cleanup
		return code
	case <-time.After(within):
		t.Fatalf("run did not return within %s", within)
		return -1
	}
}

// httpGet is a context-bound GET.
func httpGet(c *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

func get(t *testing.T, c *http.Client, url string) (int, http.Header) {
	t.Helper()
	res, err := httpGet(c, url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	return res.StatusCode, res.Header
}

// slowHandler adds /test/slow (sleeps d) and /test/stall (reads the body
// until the client sends it, i.e. forever for a stalled upload).
func slowHandler(d time.Duration, started chan<- struct{}) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/test/slow":
				if started != nil {
					started <- struct{}{}
				}
				time.Sleep(d)
				_, _ = io.WriteString(w, "slow done")
			case "/test/stall":
				if started != nil {
					started <- struct{}{}
				}
				_, _ = io.Copy(io.Discard, r.Body)
			default:
				next.ServeHTTP(w, r)
			}
		})
	}
}

func TestShutdownValidation(t *testing.T) {
	t.Parallel()

	c := config.Default()
	c.HTTP.ShutdownTimeout = config.Duration(10 * time.Second)
	c.HTTP.ShutdownDelay, c.HTTP.ShutdownDrain = config.Duration(5*time.Second), config.Duration(5*time.Second)
	if c.Validate() == nil {
		t.Fatal("delay + drain == shutdown_timeout accepted")
	}
}

// Phase 0/1: /readyz is 503 during the delay while requests still succeed
// and /healthz stays 200; a clean shutdown exits 0.
func TestShutdownReadyzDuringDelay(t *testing.T) {
	t.Parallel()

	logs, log := testLogger(t)
	r := startRun(t, testConfig(t, 5*time.Second, 1500*time.Millisecond, 200*time.Millisecond), runOpts{log: log})
	base := "http://" + r.addr
	cl := &http.Client{Transport: &http.Transport{}} // own pool: its idle connections are closed below
	if code, _ := get(t, cl, base+"/readyz"); code != 200 {
		t.Fatalf("readyz before shutdown: %d", code)
	}
	r.signal()
	deadline := time.Now().Add(time.Second)
	for {
		code, _ := get(t, &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}, base+"/readyz")
		if code == http.StatusServiceUnavailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("readyz never became 503")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code, h := get(t, cl, base+"/healthz"); code != 200 || h.Get("Connection") == "close" {
		t.Fatalf("healthz during delay: %d %v", code, h)
	}
	if code, _ := get(t, cl, base+"/api/config"); code != 200 {
		t.Fatalf("api during delay: %d", code)
	}
	if time.Since(r.start) > 1200*time.Millisecond {
		t.Fatal("checks ran past the delay; test too slow to be meaningful")
	}
	cl.CloseIdleConnections()
	if code := r.wait(t, 10*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, phase := range []string{"phase 0", "phase 1", "phase 2", "phase 3", "shutdown complete"} {
		if !strings.Contains(logs.String(), phase) {
			t.Errorf("no %q log line", phase)
		}
	}
}

// Phase 2: an HTTP/1.1 keep-alive client gets "Connection: close" on a
// request sent mid-drain (no reset), the drain then ends early, and the
// listener still accepts during the drain.
func TestShutdownDrainConnectionClose(t *testing.T) {
	t.Parallel()

	r := startRun(t, testConfig(t, 10*time.Second, 100*time.Millisecond, 5*time.Second), runOpts{})
	base := "http://" + r.addr
	tr := &http.Transport{MaxIdleConnsPerHost: 1}
	cl := &http.Client{Transport: tr}
	if code, h := get(t, cl, base+"/healthz"); code != 200 || h.Get("Connection") == "close" {
		t.Fatalf("before: %d %v", code, h)
	}
	r.signal()
	time.Sleep(400 * time.Millisecond) // into the drain
	// A new connection is still accepted during the drain.
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", r.addr)
	if err != nil {
		t.Fatalf("listener closed during drain: %v", err)
	}
	res, err := httpGet(cl, base+"/healthz")
	if err != nil {
		t.Fatalf("request on the kept-alive connection mid-drain: %v", err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	if res.StatusCode != 200 || !res.Close {
		t.Fatalf("mid-drain: status %d, Connection: close=%v", res.StatusCode, res.Close)
	}
	_, _ = fmt.Fprintf(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
	b, _ := io.ReadAll(c) // the server closes after the response
	_ = c.Close()
	if !strings.Contains(string(b), "200 OK") || !strings.Contains(strings.ToLower(string(b)), "connection: close") {
		t.Fatalf("new connection mid-drain: %q", b)
	}
	if code := r.wait(t, 3*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if el := time.Since(r.start); el > 3*time.Second {
		t.Fatalf("drain did not end early: %s", el)
	}
}

// The drain ends at once when there are no connections.
func TestShutdownDrainEndsEarlyWithoutConnections(t *testing.T) {
	t.Parallel()

	r := startRun(t, testConfig(t, 20*time.Second, 0, 10*time.Second), runOpts{})
	r.signal()
	if code := r.wait(t, 3*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

// Phase 3: a slow in-flight request completes.
func TestShutdownSlowRequestCompletes(t *testing.T) {
	t.Parallel()

	started := make(chan struct{}, 1)
	r := startRun(t, testConfig(t, 6*time.Second, 0, 100*time.Millisecond), runOpts{handler: slowHandler(1500*time.Millisecond, started)})
	type result struct {
		body string
		err  error
	}
	got := make(chan result, 1)
	go func() {
		res, err := httpGet(http.DefaultClient, "http://"+r.addr+"/test/slow")
		if err != nil {
			got <- result{err: err}
			return
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		got <- result{body: string(b)}
	}()
	<-started
	r.signal()
	res := <-got
	if res.err != nil || res.body != "slow done" {
		t.Fatalf("in-flight request: %q %v", res.body, res.err)
	}
	if code := r.wait(t, 5*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

// Phase 3 over HTTP/2: the client gets GOAWAY and its in-flight stream completes.
func TestShutdownHTTP2GoAway(t *testing.T) {
	t.Parallel()

	cert, key, pool := selfSigned(t)
	cfg := testConfig(t, 6*time.Second, 0, 200*time.Millisecond)
	cfg.TLS = config.TLS{Cert: cert, Key: key}
	started := make(chan struct{}, 1)
	r := startRun(t, cfg, runOpts{handler: slowHandler(1500*time.Millisecond, started)})

	nc, err := (&tls.Dialer{Config: &tls.Config{RootCAs: pool, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12}}).DialContext(t.Context(), "tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	tc, ok := nc.(*tls.Conn)
	if !ok {
		t.Fatal("not a TLS connection")
	}
	defer func() { _ = tc.Close() }()
	if p := tc.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("negotiated %q", p)
	}
	// Speak HTTP/2 frames directly, to see the GOAWAY arrive before the
	// in-flight stream's response.
	if _, err := io.WriteString(tc, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(tc, tc)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", r.addr}, {":path", "/test/slow"}} {
		_ = enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	<-started
	r.signal()
	_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	var goAway bool
	var body string
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			break // connection closed after the stream finished
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.GoAwayFrame:
			if body != "" {
				t.Fatal("GOAWAY only after the stream had finished")
			}
			goAway = true
			if f.LastStreamID < 1 {
				t.Fatalf("GOAWAY refuses the in-flight stream: last=%d", f.LastStreamID)
			}
		case *http2.DataFrame:
			if f.StreamID == 1 {
				body += string(f.Data())
			}
		}
	}
	if !goAway || body != "slow done" {
		t.Fatalf("goAway=%v body=%q", goAway, body)
	}
	if code := r.wait(t, 5*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

// At the budget, a stalled upload is cut, the count is logged and the
// exit code is non-zero.
func TestShutdownForceClosesStalledUpload(t *testing.T) {
	t.Parallel()

	logs, log := testLogger(t)
	started := make(chan struct{}, 1)
	r := startRun(t, testConfig(t, 1500*time.Millisecond, 0, 100*time.Millisecond), runOpts{handler: slowHandler(0, started), log: log})
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = fmt.Fprintf(c, "PUT /test/stall HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\npartial")
	<-started
	r.signal()
	if code := r.wait(t, 5*time.Second); code == 0 {
		t.Fatal("exit 0 after cutting a connection")
	}
	if el := time.Since(r.start); el > 2500*time.Millisecond {
		t.Fatalf("overran the budget: %s", el)
	}
	if l := logs.String(); !strings.Contains(l, "connections cut") || !strings.Contains(l, "count=1") || !strings.Contains(l, "active:1") {
		t.Fatalf("cut connections not logged:\n%s", l)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadAll(c); err != nil && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("connection not closed: %v", err)
	}
}

// closeCheckStore fails the test on any use after Close, and makes every
// Sweep slow so the sweeper is likely mid-sweep at shutdown.
type closeCheckStore struct {
	*store.Memory
	t        *testing.T
	closed   atomic.Bool
	inSweep  atomic.Int32
	sweeps   atomic.Int32
	misuse   atomic.Int32
	sweepDur time.Duration
}

func (s *closeCheckStore) check(op string) {
	if s.closed.Load() {
		s.misuse.Add(1)
		s.t.Errorf("store.%s after Close", op)
	}
}

func (s *closeCheckStore) Sweep(ctx context.Context, now time.Time, limit int) ([]store.Record, error) {
	s.check("Sweep")
	s.inSweep.Add(1)
	defer s.inSweep.Add(-1)
	s.sweeps.Add(1)
	time.Sleep(s.sweepDur) // deliberately ignores ctx
	s.check("Sweep (finished)")
	return s.Memory.Sweep(ctx, now, limit)
}

func (s *closeCheckStore) Get(ctx context.Context, k store.Kind, id string) (store.Record, error) {
	s.check("Get")
	return s.Memory.Get(ctx, k, id)
}

func (s *closeCheckStore) Ping(ctx context.Context) error {
	s.check("Ping")
	return s.Memory.Ping(ctx)
}

func (s *closeCheckStore) Close() error {
	if s.inSweep.Load() > 0 {
		s.t.Error("store closed while the sweeper was running")
	}
	s.closed.Store(true)
	return nil
}

// Phase 4: the sweeper is awaited and the store is closed last.
func TestShutdownAwaitsSweeperBeforeStoreClose(t *testing.T) {
	t.Parallel()

	st := &closeCheckStore{Memory: store.NewMemory(), t: t, sweepDur: 300 * time.Millisecond}
	o := runOpts{sweep: 5 * time.Millisecond, openStore: func(config.Database) (store.Store, error) { return st, nil }}
	r := startRun(t, testConfig(t, 5*time.Second, 0, 0), o)
	for st.inSweep.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	r.signal()
	if code := r.wait(t, 5*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !st.closed.Load() || st.misuse.Load() != 0 {
		t.Fatalf("closed=%v misuse=%d", st.closed.Load(), st.misuse.Load())
	}
}

// Phase 4: queued mail is flushed before exit.
func TestShutdownFlushesMail(t *testing.T) {
	t.Parallel()

	sink, err := mailtest.Start("127.0.0.1:0", mailtest.Options{StartTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sink.Close() }()
	m := mail.New(config.SMTP{Host: "127.0.0.1", Port: sink.Port(), From: "hush@example.com", TLS: "starttls"}, "Hush",
		mail.WithTLSConfig(sink.ClientTLS()))
	r := startRun(t, testConfig(t, 5*time.Second, 0, 0), runOpts{mailer: m})
	for range 10 {
		m.Send(mail.Message{To: "bob@example.com", Subject: "s", Body: "b", Event: "secret.viewed"})
	}
	r.signal()
	if code := r.wait(t, 5*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if n := len(sink.Messages()); n != 10 {
		t.Fatalf("delivered %d of 10 queued mails", n)
	}
}

// A second signal exits immediately.
func TestShutdownSecondSignalHardExits(t *testing.T) {
	t.Parallel()

	logs, log := testLogger(t)
	exited := make(chan int, 1)
	r := startRun(t, testConfig(t, 5*time.Second, 1500*time.Millisecond, 0), runOpts{hardExit: func(code int) { exited <- code }, log: log})
	r.signal()
	time.Sleep(50 * time.Millisecond)
	r.sigs <- syscall.SIGINT
	select {
	case code := <-exited:
		if code == 0 {
			t.Fatal("hard exit with code 0")
		}
	case <-time.After(time.Second):
		t.Fatal("second signal did not exit")
	}
	if !strings.Contains(logs.String(), "second signal") {
		t.Fatal("hard exit not logged")
	}
	r.wait(t, 5*time.Second) // in tests hardExit returns; let run finish
}
