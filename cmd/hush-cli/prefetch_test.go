package main

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// prefetchOff simulates a server with policy.prefetch_secret=false in front
// of the real one: /api/config says so (top level or under "policy"), every
// status lookup is a 404, and open can be overridden to return an error.
type prefetchFake struct {
	status, opens atomic.Int32
	openCode      string // if set, open answers with this error code
	openStatus    int
}

func (f *prefetchFake) wrap(underPolicy bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		cfg := jsonPatch("/api/config", func(m map[string]any) {
			if underPolicy {
				if p, ok := m["policy"].(map[string]any); ok {
					p["prefetchSecret"] = false
				}
			} else {
				m["prefetchSecret"] = false
			}
		})(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/config":
				cfg.ServeHTTP(w, r)
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/secrets/") && strings.Count(r.URL.Path, "/") == 3:
				f.status.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(404)
				fakeWrite(w, []byte(`{"error":"not found","code":"not_found"}`))
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/open"):
				f.opens.Add(1)
				if f.openCode != "" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(f.openStatus)
					fakeWrite(w, []byte(`{"error":"server says `+f.openCode+`","code":"`+f.openCode+`"}`))
					return
				}
				next.ServeHTTP(w, r)
			default:
				next.ServeHTTP(w, r)
			}
		})
	}
}

const prefetchNote = "Note: this server hides whether a secret is one-time; opening may destroy it."

func TestPrefetchOffPlainSecret(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	for _, underPolicy := range []bool{false, true} {
		f := &prefetchFake{}
		h := newHarness(t, nil, f.wrap(underPolicy))
		link := h.mustSend("plain", nil)
		r := h.run("", nil, "open", link)
		if r.code != 0 || r.stdout != "plain" || !strings.Contains(r.stderr, prefetchNote) {
			t.Fatalf("underPolicy=%v: %+v", underPolicy, r)
		}
		if f.status.Load() != 0 || f.opens.Load() != 1 {
			t.Fatalf("status %d opens %d", f.status.Load(), f.opens.Load())
		}
		// A file secret, too.
		path := writeFile(t, t.TempDir(), "f.txt", []byte("file data"))
		flink := h.mustSend("", nil, "--file", path)
		t.Chdir(t.TempDir())
		if r := h.run("", nil, "open", flink); r.code != 0 || !strings.Contains(r.stderr, "Saved f.txt") {
			t.Fatalf("file: %+v", r)
		}
		if f.status.Load() != 0 {
			t.Fatal("status was called")
		}
	}
}

func TestPrefetchOffPasswordGivenBefore(t *testing.T) {
	t.Parallel()

	f := &prefetchFake{}
	h := newHarness(t, nil, f.wrap(false))
	pw := map[string]string{"HUSH_PASSWORD": "hunter2"}
	link := h.mustSend("pw secret", pw, "--one-time=false")
	if r := h.run("", pw, "open", link); r.code != 0 || r.stdout != "pw secret" {
		t.Fatalf("HUSH_PASSWORD: %+v", r)
	}
	// --password-stdin is read after the open, from stdin.
	if r := h.run("hunter2\n", nil, "open", link, "--password-stdin"); r.code != 0 || r.stdout != "pw secret" {
		t.Fatalf("--password-stdin: %+v", r)
	}
	// Link and password both on stdin.
	if r := h.run(link+"\nhunter2\n", nil, "open", "-", "--password-stdin"); r.code != 0 || r.stdout != "pw secret" {
		t.Fatalf("open - --password-stdin: %+v", r)
	}
	// Wrong password: decryption fails (exit 3).
	expectCode(t, h.run("", map[string]string{"HUSH_PASSWORD": "wrong"}, "open", link), exitCrypto, "wrong key or password")
	if f.status.Load() != 0 {
		t.Fatal("status was called")
	}
}

func TestPrefetchOffPasswordMissing(t *testing.T) {
	t.Parallel()

	f := &prefetchFake{}
	h := newHarness(t, nil, f.wrap(false))
	link := h.mustSend("pw secret", map[string]string{"HUSH_PASSWORD": "hunter2"})
	r := h.run("", nil, "open", link) // stdin is not a terminal
	expectCode(t, r, exitUsage, "the secret was password protected and no password was given; it was opened on the server (if one-time, it is now destroyed)")
	if f.opens.Load() != 1 || f.status.Load() != 0 {
		t.Fatalf("opens %d status %d", f.opens.Load(), f.status.Load())
	}
	// It really is gone now.
	expectCode(t, h.run("", map[string]string{"HUSH_PASSWORD": "hunter2"}, "open", link), exitServer, "not found")
}

func TestPrefetchOffPasswordPromptOnTerminal(t *testing.T) {
	t.Parallel()

	s := seamsFor(t)
	s.isTTY = func(io.Reader) bool { return true }
	var prompted int
	s.prompt = func(r io.Reader, w io.Writer) (string, error) {
		prompted++
		return "hunter2", nil
	}
	f := &prefetchFake{}
	h := newHarness(t, nil, f.wrap(false))
	link := h.mustSend("pw secret", map[string]string{"HUSH_PASSWORD": "hunter2"}, "--one-time=false")
	if r := h.run("", nil, "open", link); r.code != 0 || r.stdout != "pw secret" || prompted != 1 {
		t.Fatalf("prompt: %+v (prompted %d)", r, prompted)
	}
	s.prompt = func(io.Reader, io.Writer) (string, error) { return "", errors.New("EOF") }
	expectCode(t, h.run("", nil, "open", link), exitUsage, "it was opened on the server")
	// A plain secret never prompts.
	prompted = 0
	s.prompt = func(io.Reader, io.Writer) (string, error) { prompted++; return "x", nil }
	plain := h.mustSend("plain", nil)
	if r := h.run("", nil, "open", plain); r.code != 0 || prompted != 0 {
		t.Fatalf("%+v prompted %d", r, prompted)
	}
}

func TestRequirePassword(t *testing.T) {
	t.Parallel()

	f := &prefetchFake{}
	h := newHarness(t, nil, f.wrap(false))
	link := h.mustSend("pw secret", map[string]string{"HUSH_PASSWORD": "hunter2"})
	expectCode(t, h.run("", nil, "open", link, "--require-password"), exitUsage, "--require-password: no password given")
	if f.opens.Load() != 0 || f.status.Load() != 0 {
		t.Fatalf("something was requested: opens %d status %d", f.opens.Load(), f.status.Load())
	}
	if r := h.run("", map[string]string{"HUSH_PASSWORD": "hunter2"}, "open", link, "--require-password"); r.code != 0 || r.stdout != "pw secret" {
		t.Fatalf("%+v", r)
	}
	// Works the same with prefetch on.
	h2 := newHarness(t, nil, nil)
	link = h2.mustSend("x", nil)
	expectCode(t, h2.run("", nil, "open", link, "--require-password"), exitUsage, "nothing was opened")
	if r := h2.run("ignored\n", nil, "open", link, "--require-password", "--password-stdin"); r.code != 0 || r.stdout != "x" {
		t.Fatalf("%+v", r)
	}
	r := runCLI(t, t.TempDir(), "", nil, "help")
	if !strings.Contains(r.stdout, "--require-password") {
		t.Fatal("help lacks --require-password")
	}
}

func TestPrefetchOffOpenErrors(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		status    int
		code      string
		exit      int
		want      string
		burnsHint bool
	}{
		{404, "not_found", exitServer, "secret not found — it may have expired or already been viewed", false},
		// The codes the server really sends (internal/server denyOpen).
		{401, "unauthorized", exitCrypto, "requires signing in; open the link in a browser", false},
		{401, "recipient_required", exitCrypto, "requires signing in; open the link in a browser", false},
		{403, "not_recipient", exitCrypto, "restricted to a different recipient", false},
		{409, "not_ready", exitServer, "still being uploaded; try again shortly", false},
		{503, "outcome_unknown", exitServer, "may already have been destroyed", true},
	} {
		t.Run(tc.code, func(t *testing.T) {
			t.Parallel()

			f := &prefetchFake{openCode: tc.code, openStatus: tc.status}
			h := newHarness(t, nil, f.wrap(false))
			link := h.mustSend("x", nil)
			expectCode(t, h.run("", nil, "open", link), tc.exit, tc.want)
			if f.opens.Load() != 1 || f.status.Load() != 0 {
				t.Fatalf("opens %d status %d", f.opens.Load(), f.status.Load())
			}
		})
	}
}

func TestPrefetchOnStillUsesStatus(t *testing.T) {
	t.Parallel()

	var status atomic.Int32
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/secrets/") && strings.Count(r.URL.Path, "/") == 3 {
				status.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	})
	link := h.mustSend("pw", map[string]string{"HUSH_PASSWORD": "p"})
	// A missing password is caught before opening, and the secret survives.
	r := h.run("", nil, "open", link)
	expectCode(t, r, exitUsage, "nothing was opened")
	if strings.Contains(r.stderr, prefetchNote) || status.Load() != 1 {
		t.Fatalf("%+v status %d", r, status.Load())
	}
	if r := h.run("", map[string]string{"HUSH_PASSWORD": "p"}, "open", link); r.code != 0 || r.stdout != "pw" {
		t.Fatalf("%+v", r)
	}
}
