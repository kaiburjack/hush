package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSleep gives t a clock that records backoff delays instead of waiting.
func fakeSleep(t *testing.T) func() []time.Duration {
	var mu sync.Mutex
	var got []time.Duration
	k := realClock
	k.sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		got = append(got, d)
		mu.Unlock()
		return ctx.Err()
	}
	seamsFor(t).clk = &k
	return func() []time.Duration {
		mu.Lock()
		defer mu.Unlock()
		return append([]time.Duration(nil), got...)
	}
}

// failFirst answers the first n matching requests with status (and
// Retry-After, if set), then passes through.
func failFirst(n int32, method, path string, status int, retryAfter, body string, count *atomic.Int32) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == method && (r.URL.Path == path || strings.HasSuffix(path, "*") && strings.HasPrefix(r.URL.Path, strings.TrimSuffix(path, "*"))) {
				if count.Add(1) <= n {
					if retryAfter != "" {
						w.Header().Set("Retry-After", retryAfter)
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					fakeWrite(w, []byte(body))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func TestIdempotentGetIsRetried(t *testing.T) {
	t.Parallel()

	sleeps := fakeSleep(t)
	var n atomic.Int32
	h := newHarness(t, nil, failFirst(2, "GET", "/api/config", 503, "", `{"error":"warming up"}`, &n))
	r := h.send("x", nil)
	if r.code != 0 {
		t.Fatalf("503, 503, 200 should succeed: %+v", r)
	}
	if n.Load() != 3 || len(sleeps()) != 2 {
		t.Fatalf("attempts %d, sleeps %v", n.Load(), sleeps())
	}
	for i, d := range sleeps() {
		if d < 0 || d > backoffBase<<i {
			t.Fatalf("sleep %d = %v", i, d)
		}
	}

	// Three failures: gives up after maxAttempts with the server's error.
	var m atomic.Int32
	h2 := newHarness(t, nil, failFirst(10, "GET", "/api/config", 502, "", `{"error":"bad gateway"}`, &m))
	expectCode(t, h2.send("x", nil), exitServer, "bad gateway")
	if m.Load() != maxAttempts {
		t.Fatalf("attempts %d", m.Load())
	}

	// Status lookup before open is retried too; non-retryable codes are not.
	var k atomic.Int32
	h3 := newHarness(t, nil, failFirst(1, "GET", "/api/secrets/*", 504, "", `{}`, &k))
	link := h3.mustSend("hello", nil)
	if r := h3.run("", nil, "open", link); r.code != 0 || r.stdout != "hello" {
		t.Fatalf("%+v", r)
	}
	var j atomic.Int32
	h4 := newHarness(t, nil, failFirst(10, "GET", "/api/config", 500, "", `{"error":"boom"}`, &j))
	expectCode(t, h4.send("x", nil), exitServer, "boom")
	if j.Load() != 1 {
		t.Fatalf("500 retried: %d", j.Load())
	}
}

func TestNetworkErrorOnGetIsRetried(t *testing.T) {
	t.Parallel()

	sleeps := fakeSleep(t)
	dead := httptest.NewServer(nil)
	u := dead.URL
	dead.Close()
	expectCode(t, runCLI(t, t.TempDir(), "x", nil, "send", "--url", u), exitServer, "cannot reach")
	if len(sleeps()) != maxAttempts-1 {
		t.Fatalf("sleeps %v", sleeps())
	}
}

func TestRetryAfterIsHonored(t *testing.T) {
	t.Parallel()

	sleeps := fakeSleep(t)
	fixed := time.Now()
	seamsFor(t).clk.now = func() time.Time { return fixed }

	var n atomic.Int32
	h := newHarness(t, nil, failFirst(1, "GET", "/api/config", 503, "2", `{}`, &n))
	if r := h.send("x", nil); r.code != 0 {
		t.Fatal(r)
	}
	if s := sleeps(); len(s) != 1 || s[0] != 2*time.Second {
		t.Fatalf("seconds: %v", s)
	}

	date := fixed.Add(5 * time.Second).UTC().Format(http.TimeFormat)
	var m atomic.Int32
	h2 := newHarness(t, nil, failFirst(1, "GET", "/api/config", 429, date, `{}`, &m))
	if r := h2.send("x", nil); r.code != 0 {
		t.Fatal(r)
	}
	if s := sleeps(); len(s) != 2 || s[1] < 4*time.Second || s[1] > 5*time.Second {
		t.Fatalf("HTTP date: %v", s)
	}

	// Capped at 30s.
	var k atomic.Int32
	h3 := newHarness(t, nil, failFirst(1, "GET", "/api/config", 503, "100", `{}`, &k))
	if r := h3.send("x", nil, "--timeout", "5m"); r.code != 0 {
		t.Fatal(r)
	}
	if s := sleeps(); len(s) != 3 || s[2] != retryAfterCap {
		t.Fatalf("cap: %v", s)
	}
	for in, want := range map[string]time.Duration{"": -1, "x": -1, "-3": -1, "0": 0, "7": 7 * time.Second, fixed.Add(-time.Hour).UTC().Format(http.TimeFormat): 0} {
		if got := realClock.parseRetryAfter(in); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestRetryAfterBeyondBudgetFailsFast(t *testing.T) {
	t.Parallel()

	sleeps := fakeSleep(t)
	var n atomic.Int32
	h := newHarness(t, nil, failFirst(10, "GET", "/api/config", 503, "10", `{"error":"maintenance"}`, &n))
	start := time.Now()
	r := h.send("x", nil, "--timeout", "1s")
	expectCode(t, r, exitServer, "server busy, retry after 10s")
	if n.Load() != 1 || len(sleeps()) != 0 || time.Since(start) > time.Second {
		t.Fatalf("attempts %d sleeps %v after %v", n.Load(), sleeps(), time.Since(start))
	}
}

func TestNonIdempotentCallsAreNeverRetried(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	sleeps := fakeSleep(t)
	// open → 503 outcome_unknown: one request, message shown, exit 2.
	var o2 atomic.Int32
	h2 := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/open") {
				o2.Add(1)
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(503)
				fakeWrite(w, []byte(`{"error":"the outcome of this request is unknown","code":"outcome_unknown"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	link := h2.mustSend("burn", nil)
	r := h2.run("", nil, "open", link)
	expectCode(t, r, exitServer, "the outcome of this request is unknown")
	if !strings.Contains(r.stderr, "may already have been destroyed") || o2.Load() != 1 {
		t.Fatalf("opens %d: %+v", o2.Load(), r)
	}
	// Plain 503 on open: still one request.
	var o3 atomic.Int32
	h3 := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/open") {
				o3.Add(1)
				w.WriteHeader(503)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	link = h3.mustSend("burn", nil)
	expectCode(t, h3.run("", nil, "open", link), exitServer, "503")
	if o3.Load() != 1 {
		t.Fatalf("plain 503 open retried: %d", o3.Load())
	}

	// 429 on create: one request, Retry-After in the message.
	var creates atomic.Int32
	h4 := newHarness(t, nil, failFirst(10, "POST", "/api/secrets", 429, "7", `{"error":"slow down","code":"rate_limited"}`, &creates))
	expectCode(t, h4.send("x", nil), exitServer, "slow down (429 rate_limited); retry after 7s")
	if creates.Load() != 1 {
		t.Fatalf("create sent %d times", creates.Load())
	}

	// 503 on the file download (one-time token): one request.
	var dl atomic.Int32
	h6 := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/file") {
				dl.Add(1)
				w.WriteHeader(503)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	path := writeFile(t, t.TempDir(), "f.bin", []byte("data"))
	link = h6.mustSend("", nil, "--file", path)
	t.Chdir(t.TempDir())
	expectCode(t, h6.run("", nil, "open", link), exitServer, "503")
	if dl.Load() != 1 {
		t.Fatalf("download sent %d times", dl.Load())
	}
	if len(sleeps()) != 0 {
		t.Fatalf("slept before a non-idempotent call: %v", sleeps())
	}
}

func TestBackoffHasBoundedJitter(t *testing.T) {
	t.Parallel()

	for i := 1; i <= 8; i++ {
		ceil := min(backoffCap, backoffBase<<(i-1))
		seen := map[time.Duration]bool{}
		for range 500 {
			d := realClock.backoff(i)
			if d < 0 || d > ceil {
				t.Fatalf("backoff(%d) = %v > %v", i, d, ceil)
			}
			seen[d] = true
		}
		if len(seen) < 100 {
			t.Fatalf("backoff(%d) has little jitter: %d distinct values", i, len(seen))
		}
	}
	k := realClock
	k.jitter = func(n int64) int64 { return n } // the upper bound
	want := []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 4 * time.Second, 4 * time.Second, 4 * time.Second}
	for i, w := range want {
		if got := k.backoff(i + 1); got != w {
			t.Errorf("ceiling %d: %v, want %v", i+1, got, w)
		}
	}
	if k.backoff(1000) != backoffCap {
		t.Error("large attempt numbers overflow")
	}
}

func TestInterruptDuringBackoff(t *testing.T) {
	t.Parallel()

	busy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "20")
		w.WriteHeader(503)
	}))
	defer busy.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	var out, errb bytes.Buffer
	e := env{stdin: strings.NewReader("x"), stdout: &out, stderr: &errb, getenv: func(string) string { return "" }, homeDir: func() (string, error) { return t.TempDir(), nil }}
	start := time.Now()
	code := run(ctx, []string{"send", "--url", busy.URL, "--timeout", "1m"}, e)
	if d := time.Since(start); code != exitInterrupted || !strings.Contains(errb.String(), "interrupted") || d > 2*time.Second {
		t.Fatalf("exit %d after %v: %q", code, d, errb.String())
	}
}
