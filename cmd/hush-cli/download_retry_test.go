package main

import (
	"bytes"
	"crypto/rand"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// downloadFails answers the first n file downloads with fail (and counts
// every download).
func downloadFails(n int32, count *atomic.Int32, fail func(w http.ResponseWriter, r *http.Request)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/file") && count.Add(1) <= n {
				fail(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func answer(status int, retryAfter, body string) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fakeWrite(w, []byte(body))
	}
}

// dropConn closes the connection without any response.
func dropConn(w http.ResponseWriter, _ *http.Request) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		panic(err)
	}
	_ = conn.Close() // the point: no response at all
}

// sendOneTimeFile sends a random one-time file and returns its link,
// contents and an output path for open -o.
func sendOneTimeFile(t *testing.T, h *harness) (link string, data []byte, out string) {
	t.Helper()
	data = make([]byte, 1000)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	link = h.mustSend("", nil, "--file", writeFile(t, t.TempDir(), "a.bin", data)) // one-time by default
	return link, data, filepath.Join(t.TempDir(), "out.bin")
}

// A one-time file whose download meets a temporary failure before any
// byte (the server restored the claim and says retry; a proxy's 502/504 or
// 429; a connection lost before the answer) is downloaded with the same
// token on a retry, instead of being lost with the token.
func TestOneTimeDownloadRetriedAfterTransientFailure(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		fail      func(w http.ResponseWriter, r *http.Request)
		wantSleep time.Duration // -1: backoff
		fails     int32
	}{
		"503 claim restored":  {answer(503, "1", `{"error":"file storage is temporarily unavailable; try again shortly","code":"unavailable"}`), time.Second, 1},
		"503 outcome unknown": {answer(503, "5", `{"error":"the storage backend failed mid-request","code":"outcome_unknown"}`), 5 * time.Second, 1},
		"502 proxy":           {answer(502, "", `<html>bad gateway</html>`), -1, 1},
		"504 proxy":           {answer(504, "", ``), -1, 1},
		"429 transfers":       {answer(429, "2", `{"error":"too many transfers","code":"rate_limited"}`), 2 * time.Second, 1},
		// Twice: Go's transport itself replays a GET once when a reused
		// connection drops before the answer.
		"connection dropped": {dropConn, -1, 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sleeps := fakeSleep(t)
			var n atomic.Int32
			fails := tc.fails
			h := newHarness(t, nil, downloadFails(fails, &n, tc.fail))
			link, data, out := sendOneTimeFile(t, h)
			r := h.run("", nil, "open", link, "-o", out)
			if r.code != 0 {
				t.Fatalf("open after a transient failure: %+v", r)
			}
			if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, data) { //nolint:gosec // G304: the test's own temp file
				t.Fatalf("saved file: %v", err)
			}
			s := sleeps()
			if n.Load() != fails+1 || len(s) < 1 || len(s) > int(fails) || !strings.Contains(r.stderr, "the download failed") || !strings.Contains(r.stderr, "retrying") {
				t.Fatalf("downloads %d, sleeps %v, stderr %q", n.Load(), s, r.stderr)
			}
			if tc.wantSleep >= 0 && s[0] != tc.wantSleep {
				t.Fatalf("slept %v, want Retry-After %v", s[0], tc.wantSleep)
			}
			if tc.wantSleep < 0 && (s[0] < 0 || s[0] > backoffBase) {
				t.Fatalf("backoff %v", s[0])
			}
			// The claim was used up by the successful download.
			expectCode(t, h.run("", nil, "open", link), exitServer, "not found")
		})
	}
}

// When every attempt fails, the CLI stops after maxDownloadAttempts and
// says that the one-time file is claimed and cannot be fetched again.
func TestOneTimeDownloadGivesUpWithClaimNote(t *testing.T) {
	t.Parallel()

	sleeps := fakeSleep(t)
	var n atomic.Int32
	h := newHarness(t, nil, downloadFails(100, &n, answer(503, "1", `{"error":"file storage is temporarily unavailable","code":"unavailable"}`)))
	link, _, out := sendOneTimeFile(t, h)
	r := h.run("", nil, "open", link, "-o", out)
	expectCode(t, r, exitServer, "open: download failed: server: file storage is temporarily unavailable (503 unavailable)")
	for _, want := range []string{"claimed when it was opened", "existed only in this run", "Ask the sender to send it again"} {
		if !strings.Contains(r.stderr, want) {
			t.Fatalf("missing %q in %q", want, r.stderr)
		}
	}
	if n.Load() != maxDownloadAttempts || len(sleeps()) != maxDownloadAttempts-1 {
		t.Fatalf("downloads %d, sleeps %v", n.Load(), sleeps())
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("output written")
	}
}

// A retry answered 404: an earlier attempt reached the server and used the
// claim (its answer was lost). Said so, with the claim note.
func TestOneTimeDownloadRetryFindsClaimUsed(t *testing.T) {
	t.Parallel()

	fakeSleep(t)
	var n atomic.Int32
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/file") && n.Add(1) == 1 {
				// The server consumes the claim, but a proxy loses its answer.
				next.ServeHTTP(&discardWriter{h: http.Header{}}, r)
				answer(502, "", "bad gateway")(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	link, _, out := sendOneTimeFile(t, h)
	r := h.run("", nil, "open", link, "-o", out)
	expectCode(t, r, exitServer, "used up the download")
	if !strings.Contains(r.stderr, "claimed when it was opened") || n.Load() != 2 {
		t.Fatalf("downloads %d: %q", n.Load(), r.stderr)
	}
}

// discardWriter is a ResponseWriter that throws the answer away.
type discardWriter struct{ h http.Header }

func (d *discardWriter) Header() http.Header         { return d.h }
func (d *discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardWriter) WriteHeader(int)             {}

// Failures that a repeat cannot fix are not retried, and neither is a
// download whose answer has started (the server consumed the claim when it
// started streaming), nor a Retry-After beyond --timeout.
func TestDownloadNotRetried(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		fail    func(w http.ResponseWriter, r *http.Request)
		args    []string
		want    string
		code    int
		multi   bool // a multi-view file: the link opens it again
		started bool // the answer had started
	}{
		"500": {fail: answer(500, "", `{"error":"boom","code":"internal"}`), want: "boom (500 internal)", code: exitServer},
		"404": {fail: answer(404, "", `{"error":"file not found","code":"not_found"}`), want: "file not found", code: exitServer},
		"403": {fail: answer(403, "", `{"error":"no","code":"forbidden"}`), want: "(403 forbidden)", code: exitCrypto},
		"cut off mid-body": {fail: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(200)
			fakeWrite(w, bytes.Repeat([]byte{1}, 100))
			if err := http.NewResponseController(w).Flush(); err != nil {
				panic(err)
			}
			panic(http.ErrAbortHandler)
		}, want: "it is incomplete or was modified", code: exitCrypto, started: true},
		"Retry-After beyond --timeout": {fail: answer(503, "20", `{"error":"busy","code":"unavailable"}`), args: []string{"--timeout", "10s"}, want: "busy (503 unavailable)", code: exitServer},
		"multi-view":                   {fail: answer(500, "", `{"error":"boom","code":"internal"}`), want: "open the link again", code: exitServer, multi: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sleeps := fakeSleep(t)
			var n atomic.Int32
			h := newHarness(t, nil, downloadFails(1, &n, tc.fail))
			link, _, out := sendOneTimeFile(t, h)
			if tc.multi {
				link = h.mustSend("", nil, "--file", writeFile(t, t.TempDir(), "m.bin", []byte("multi")), "--one-time=false")
			}
			r := h.run("", nil, append([]string{"open", link, "-o", out}, tc.args...)...)
			if r.code != tc.code || !strings.Contains(r.stderr, tc.want) {
				t.Fatalf("want exit %d with %q: %+v", tc.code, tc.want, r)
			}
			if n.Load() != 1 || len(sleeps()) != 0 {
				t.Fatalf("downloads %d, sleeps %v", n.Load(), sleeps())
			}
			if !tc.multi && !tc.started && !strings.Contains(r.stderr, "claimed when it was opened") {
				t.Fatalf("no lost-secret note: %q", r.stderr)
			}
		})
	}
}
