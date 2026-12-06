package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTimeoutFlagsAndEnv(t *testing.T) {
	t.Parallel()

	resolve := func(envs map[string]string, args ...string) (timeouts, error) {
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		f := addTimeoutFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return f.resolve(env{getenv: func(k string) string { return envs[k] }})
	}
	if to, err := resolve(nil); err != nil || to.call != 2*time.Minute || to.idle != 90*time.Second {
		t.Fatalf("defaults: %+v %v", to, err)
	}
	if to, err := resolve(map[string]string{"HUSH_TIMEOUT": "5m", "HUSH_IDLE_TIMEOUT": "3m"}); err != nil || to.call != 5*time.Minute || to.idle != 3*time.Minute {
		t.Fatalf("env: %+v %v", to, err)
	}
	if to, err := resolve(map[string]string{"HUSH_TIMEOUT": "5m", "HUSH_IDLE_TIMEOUT": "bogus"}, "--timeout", "30s", "--idle-timeout", "1m30s"); err != nil || to.call != 30*time.Second || to.idle != 90*time.Second {
		t.Fatalf("flags beat env: %+v %v", to, err)
	}
	for _, bad := range []string{"0", "0s", "-1s", "abc", "90", "25h", "1y"} {
		if _, err := resolve(nil, "--timeout", bad); err == nil || !strings.Contains(err.Error(), "--timeout") {
			t.Errorf("--timeout %q: %v", bad, err)
		}
		if _, err := resolve(map[string]string{"HUSH_IDLE_TIMEOUT": bad}); err == nil || !strings.Contains(err.Error(), "HUSH_IDLE_TIMEOUT") {
			t.Errorf("HUSH_IDLE_TIMEOUT %q: %v", bad, err)
		}
	}
	// Validated before anything is sent, on both commands.
	expectCode(t, runCLI(t, t.TempDir(), "x", nil, "send", "--url", "http://127.0.0.1:1", "--timeout", "0"), exitUsage, "--timeout")
	expectCode(t, runCLI(t, t.TempDir(), "", map[string]string{"HUSH_IDLE_TIMEOUT": "-5s"}, "open", "http://127.0.0.1:1/s/AAAAAAAAAAAAAAAAAAAAAA#"+b64(make([]byte, 32))), exitUsage, "HUSH_IDLE_TIMEOUT")
	r := runCLI(t, t.TempDir(), "", nil, "help")
	for _, want := range []string{"--timeout DUR", "HUSH_TIMEOUT", "--idle-timeout DUR", "HUSH_IDLE_TIMEOUT", "default 90s"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("help lacks %q", want)
		}
	}
}

func TestTransportSettings(t *testing.T) {
	t.Parallel()

	c, err := newClient("https://hush.example", "")
	if err != nil {
		t.Fatal(err)
	}
	tr := c.tr
	if c.http.Transport != tr {
		t.Fatal("client does not use its transport")
	}
	if tr.TLSHandshakeTimeout != 10*time.Second || tr.ExpectContinueTimeout != time.Second || tr.IdleConnTimeout != 30*time.Second ||
		tr.MaxIdleConnsPerHost != 2 || !tr.ForceAttemptHTTP2 || tr.ResponseHeaderTimeout != 90*time.Second || tr.DialContext == nil {
		t.Fatalf("transport: %+v", tr)
	}
	if reflect.ValueOf(tr.Proxy).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		t.Fatal("Proxy is not ProxyFromEnvironment")
	}
	if c.callTimeout != 2*time.Minute || c.idle != 90*time.Second {
		t.Fatalf("client: %v %v", c.callTimeout, c.idle)
	}
	c.setTimeouts(timeouts{call: time.Minute, idle: 7 * time.Second})
	if tr.ResponseHeaderTimeout != 7*time.Second || c.idle != 7*time.Second || c.callTimeout != time.Minute {
		t.Fatal("setTimeouts did not apply")
	}
}

func TestStalledBodyHitsIdleTimeoutFlag(t *testing.T) {
	t.Parallel()

	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fakeWrite(w, []byte(`{"limits":`))
		fakeFlush(w)
		<-r.Context().Done()
	}))
	defer stall.Close()
	start := time.Now()
	r := runCLI(t, t.TempDir(), "x", nil, "send", "--url", stall.URL, "--idle-timeout", "300ms")
	expectCode(t, r, exitServer, "no progress for 300ms (raise with --idle-timeout)")
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestNoHeadersHitsTimeout(t *testing.T) {
	t.Parallel()

	silent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer silent.Close()
	start := time.Now()
	r := runCLI(t, t.TempDir(), "x", nil, "send", "--url", silent.URL, "--idle-timeout", "300ms")
	expectCode(t, r, exitServer, "sent no response for 300ms (raise with --idle-timeout)")
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
	// The whole-call limit applies when it is the shorter one.
	r = runCLI(t, t.TempDir(), "x", map[string]string{"HUSH_TIMEOUT": "300ms"}, "send", "--url", silent.URL)
	expectCode(t, r, exitServer, "did not answer within 300ms (raise with --timeout)")
}

// A transfer that keeps making progress is never cut off, however long it
// takes in total.
func TestSlowSteadyTransferIsNotAborted(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/file") {
				rec := httptest.NewRecorder()
				next.ServeHTTP(rec, r)
				body := rec.Body.Bytes()
				w.Header().Set("Content-Length", rec.Header().Get("Content-Length"))
				w.WriteHeader(rec.Code)
				for len(body) > 0 { // ~1.2s in total, 100ms between pieces
					n := min(len(body), len(rec.Body.Bytes())/12+1)
					fakeWrite(w, body[:n])
					fakeFlush(w)
					body = body[n:]
					time.Sleep(100 * time.Millisecond)
				}
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	data := bytes.Repeat([]byte("slow but steady "), 4096)
	path := writeFile(t, t.TempDir(), "slow.bin", data)
	link := h.mustSend("", nil, "--file", path)
	dst := t.TempDir()
	start := time.Now()
	r := h.run("", nil, "open", link, "-o", filepath.Join(dst, "out"), "--idle-timeout", "400ms", "--timeout", "500ms")
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	if d := time.Since(start); d < time.Second {
		t.Fatalf("transfer was not slow (%v): the test proves nothing", d)
	}
	if got := readFile(filepath.Join(dst, "out")); !bytes.Equal(got, data) {
		t.Fatal("content differs")
	}
}

func TestInterruptAbortsPromptly(t *testing.T) {
	t.Parallel()

	silent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer silent.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	var out, errb bytes.Buffer
	e := env{stdin: strings.NewReader("x"), stdout: &out, stderr: &errb, getenv: func(string) string { return "" }, homeDir: func() (string, error) { return t.TempDir(), nil }}
	start := time.Now()
	code := run(ctx, []string{"send", "--url", silent.URL}, e) // default timeouts: 2m / 90s
	if d := time.Since(start); code != exitInterrupted || !strings.Contains(errb.String(), "interrupted") || d > 2*time.Second {
		t.Fatalf("exit %d after %v: %q", code, d, errb.String())
	}
}

// Opening burns a one-time secret, so a failed open is never retried, and
// the user is told the secret may be gone.
func TestFailedOpenIsNotRetried(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"reset before the answer", "reset mid-answer"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()

			var opens atomic.Int32
			h := newHarness(t, nil, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/open") {
						opens.Add(1)
						next.ServeHTTP(httptest.NewRecorder(), r) // really burns it
						conn, buf, err := http.NewResponseController(w).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						if mode == "reset mid-answer" {
							if _, err := buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"ciphertext\":\"AQ"); err != nil {
								t.Error(err)
							}
							if err := buf.Flush(); err != nil {
								t.Error(err)
							}
						}
						if err := conn.Close(); err != nil {
							t.Error(err)
						}
						return
					}
					next.ServeHTTP(w, r)
				})
			})
			link := h.mustSend("burn me", nil)
			r := h.run("", nil, "open", link)
			expectCode(t, r, exitServer, "one-time secret may already have been destroyed")
			if n := opens.Load(); n != 1 {
				t.Fatalf("open was sent %d times", n)
			}
			expectCode(t, h.run("", nil, "open", link), exitServer, "not found")
		})
	}
}

// Guard against an accidental retry layer around create as well.
func TestFailedCreateIsNotRetried(t *testing.T) {
	t.Parallel()

	var creates atomic.Int32
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/api/secrets" {
				creates.Add(1)
				next.ServeHTTP(httptest.NewRecorder(), r)
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				if err := conn.Close(); err != nil {
					t.Error(err)
				}
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	expectCode(t, h.send("x", nil), exitServer, "may have been stored anyway")
	if n := creates.Load(); n != 1 {
		t.Fatalf("create was sent %d times", n)
	}
}
