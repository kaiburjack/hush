package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/server"
	"github.com/HBTGmbH/hush/internal/store"
)

// harness runs the real Hush server in-process; wrap lets a test interpose
// (to tamper with answers or simulate an older/different server).
type harness struct {
	t    *testing.T
	ts   *httptest.Server
	st   store.Store
	wrap func(next http.Handler) http.Handler
	home string

	mu   sync.Mutex
	reqs []*http.Request
}

func newHarness(t *testing.T, mutate func(*config.Config), wrap func(next http.Handler) http.Handler) *harness {
	t.Helper()
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Dir = t.TempDir()
	cfg.RateLimit.Enabled = false
	cfg.Audit.Enabled = false
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	bl, err := blob.NewDisk(cfg.Files.Dir, testNamer(t))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, st: st, wrap: wrap, home: t.TempDir()}
	h.ts = httptest.NewUnstartedServer(nil)
	srv, err := server.New(server.Options{Config: cfg, Store: st, Blobs: bl, BaseURL: "http://" + h.ts.Listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler = srv
	if wrap != nil {
		handler = wrap(srv)
	}
	h.ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.reqs = append(h.reqs, r.Clone(context.WithoutCancel(r.Context()))) // kept after the request ends
		h.mu.Unlock()
		handler.ServeHTTP(w, r)
	})
	h.ts.Start()
	t.Cleanup(h.ts.Close)
	return h
}

// testSeams holds each test's injected seams (fake clock, short timeouts,
// file system failures, a fake terminal), applied by runCLI to the env of
// every CLI run of that test. Nothing package-level is replaced, so tests
// using them can run in parallel.
var testSeams sync.Map // *testing.T -> *env

// seamsFor returns t's seams for the test to set (fields left nil are the
// real ones).
func seamsFor(t *testing.T) *env {
	t.Helper()
	v, loaded := testSeams.LoadOrStore(t, &env{})
	if !loaded {
		t.Cleanup(func() { testSeams.Delete(t) })
	}
	s, _ := v.(*env)
	return s
}

// filesFor returns t's file system calls (the real ones until changed).
func filesFor(t *testing.T) *fileOps {
	t.Helper()
	s := seamsFor(t)
	if s.files == nil {
		fs := realFiles
		s.files = &fs
	}
	return s.files
}

type result struct {
	code           int
	stdout, stderr string
}

func (h *harness) run(stdin string, envs map[string]string, args ...string) result {
	h.t.Helper()
	return runCLI(h.t, h.home, stdin, envs, args...)
}

func runCLI(t *testing.T, home, stdin string, envs map[string]string, args ...string) result {
	t.Helper()
	return runCLIContext(context.Background(), t, home, stdin, envs, args...)
}

// runCLIContext is runCLI with a context the test can cancel (Ctrl-C).
func runCLIContext(ctx context.Context, t *testing.T, home, stdin string, envs map[string]string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	e := env{
		stdin: strings.NewReader(stdin), stdout: &out, stderr: &errb,
		getenv:  func(k string) string { return envs[k] },
		homeDir: func() (string, error) { return home, nil },
	}
	if v, ok := testSeams.Load(t); ok {
		s, _ := v.(*env)
		e.clk, e.timeouts, e.isTTY, e.isTermW, e.prompt, e.files = s.clk, s.timeouts, s.isTTY, s.isTermW, s.prompt, s.files
	}
	code := run(ctx, args, e)
	return result{code, out.String(), errb.String()}
}

func (h *harness) send(stdin string, envs map[string]string, args ...string) result {
	h.t.Helper()
	return h.run(stdin, envs, append([]string{"send", "--url", h.ts.URL}, args...)...)
}

func (h *harness) mustSend(stdin string, envs map[string]string, args ...string) string {
	h.t.Helper()
	r := h.send(stdin, envs, args...)
	if r.code != 0 {
		h.t.Fatalf("send failed (%d): %s", r.code, r.stderr)
	}
	return strings.TrimSpace(r.stdout)
}

func (h *harness) requests() []*http.Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]*http.Request(nil), h.reqs...)
}

func expectCode(t *testing.T, r result, code int, contains string) {
	t.Helper()
	if r.code != code || !strings.Contains(r.stderr, contains) {
		t.Fatalf("want exit %d with %q, got %d\nstdout: %s\nstderr: %s", code, contains, r.code, r.stdout, r.stderr)
	}
}

// ---- text ----

func TestTextOneTimeRoundTrip(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link := h.mustSend("hunter2 ✓", nil)
	if !strings.HasPrefix(link, h.ts.URL+"/s/") || !strings.Contains(link, "#") {
		t.Fatalf("link %q", link)
	}
	r := h.run("", nil, "open", link)
	if r.code != 0 || r.stdout != "hunter2 ✓" {
		t.Fatalf("open: %+v", r)
	}
	expectCode(t, h.run("", nil, "open", link), exitServer, "not found")
}

func TestTextMultiViewAndTrackingLink(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	r := h.send("again and again", nil, "--one-time=false", "--expiration", "1d")
	if r.code != 0 || !strings.Contains(r.stderr, h.ts.URL+"/receipt#") {
		t.Fatalf("send: %+v", r)
	}
	link := strings.TrimSpace(r.stdout)
	for range 3 {
		if o := h.run("", nil, "open", link); o.code != 0 || o.stdout != "again and again" {
			t.Fatalf("open: %+v", o)
		}
	}
	// --receipt=false: no tracking link.
	r = h.send("no receipt", nil, "--receipt=false")
	if r.code != 0 && strings.Contains(r.stderr, "unknown field") {
		t.Skip("server does not support the receipt option yet")
	}
	if r.code != 0 || strings.Contains(r.stderr, "/receipt#") {
		t.Fatalf("receipt=false: %+v", r)
	}
}

func TestPasswordProtectedText(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	pw := map[string]string{"HUSH_PASSWORD": "pässword"}
	link := h.mustSend("guarded", pw)
	// Without a password nothing is opened (the one-time secret survives).
	expectCode(t, h.run("", nil, "open", link), exitUsage, "password protected")
	if r := h.run("pässword\n", nil, "open", link, "--password-stdin"); r.code != 0 || r.stdout != "guarded" {
		t.Fatalf("open with password: %+v", r)
	}
	// Wrong password on a fresh one-time secret: decryption fails, and the secret is gone.
	link = h.mustSend("guarded2", pw)
	expectCode(t, h.run("", map[string]string{"HUSH_PASSWORD": "nope"}, "open", link), exitCrypto, "destroyed")
	// --password-stdin cannot be combined with a secret on stdin.
	expectCode(t, h.send("x", nil, "--password-stdin"), exitUsage, "needs --file")
}

func TestSeparateKey(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	r := h.send("split", nil, "--separate-key", "--one-time=false")
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	if r.code != 0 || len(lines) != 2 || strings.Contains(lines[0], "#") {
		t.Fatalf("separate: %+v", r)
	}
	expectCode(t, h.run("", nil, "open", lines[0]), exitUsage, "no key")
	if o := h.run("", nil, "open", lines[0], "--key", lines[1]); o.code != 0 || o.stdout != "split" {
		t.Fatalf("open with --key: %+v", o)
	}
	if o := h.run("", nil, "open", "--key", lines[1], lines[0]); o.code != 0 {
		t.Fatalf("flags before link: %+v", o)
	}
}

func TestWrongKeyAndBadLinks(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link := h.mustSend("secret", nil, "--one-time=false")
	base, _, _ := strings.Cut(link, "#")
	other := make([]byte, 32)
	rand.Read(other)
	expectCode(t, h.run("", nil, "open", base+"#"+b64(other)), exitCrypto, "decryption failed")
	expectCode(t, h.run("", nil, "open", base+"#short"), exitUsage, "not valid")
	expectCode(t, h.run("", nil, "open", h.ts.URL+"/x/abc#k"), exitUsage, "not a Hush link")
	expectCode(t, h.run("", nil, "open", h.ts.URL+"/s/AAAAAAAAAAAAAAAAAAAAAA#"+b64(other)), exitServer, "not found")
	expectCode(t, h.run("", nil, "open"), exitUsage, "exactly one link")
	expectCode(t, h.run("", nil, "open", link, link), exitUsage, "exactly one link")
}

func b64(b []byte) string {
	s := strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(stdB64(b))
	return s
}

func TestInputValidation(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	expectCode(t, h.send("", nil), exitUsage, "nothing to send")
	expectCode(t, h.send("\xff\xfe", nil), exitUsage, "not UTF-8")
	expectCode(t, h.send("x", nil, "extra-arg"), exitUsage, "unexpected argument")
	expectCode(t, h.send("x", nil, "--note", "n"), exitUsage, "--note only applies")
	expectCode(t, h.send("x", nil, "--expiration", "1.5h"), exitUsage, "whole numbers")
	expectCode(t, h.send("x", nil, "--bogus"), exitUsage, "flag provided but not defined")
	expectCode(t, h.run("x", nil, "send"), exitUsage, "--url is required")
	expectCode(t, h.run("", nil, "frobnicate"), exitUsage, "unknown command")
	if r := h.run("", nil); r.code != exitUsage {
		t.Fatal("no args")
	}
	if r := h.run("", nil, "version"); r.code != 0 || !strings.Contains(r.stdout, "hush-cli") {
		t.Fatal("version")
	}
	if r := h.run("", nil, "help"); r.code != 0 || !strings.Contains(r.stdout, "Exit codes") {
		t.Fatal("help")
	}
}

// ---- files ----

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFileRoundTrip(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	h := newHarness(t, nil, nil)
	src := t.TempDir()
	data := make([]byte, 3<<20+7) // four chunks
	rand.Read(data)
	path := writeFile(t, src, "report.pdf", data)
	link := h.mustSend("", nil, "--file", path, "--note", "Q3 numbers", "--one-time=false")

	dst := t.TempDir()
	t.Chdir(dst)
	r := h.run("", nil, "open", link)
	if r.code != 0 || !strings.Contains(r.stderr, "Note: Q3 numbers") || !strings.Contains(r.stderr, "Saved report.pdf") {
		t.Fatalf("open: %+v", r)
	}
	got := readFile(filepath.Join(dst, "report.pdf"))
	if !bytes.Equal(got, data) {
		t.Fatal("file content differs")
	}
	// Same name again: never overwrites, picks a free name.
	if r := h.run("", nil, "open", link); r.code != 0 || !strings.Contains(r.stderr, "Saved report (1).pdf") {
		t.Fatalf("second open: %+v", r)
	}
	// Explicit -o: refuses to overwrite without --force (before opening).
	out := filepath.Join(dst, "explicit.bin")
	writeFile(t, dst, "explicit.bin", []byte("old"))
	expectCode(t, h.run("", nil, "open", link, "-o", out), exitUsage, "already exists")
	if r := h.run("", nil, "open", link, "-o", out, "--force"); r.code != 0 {
		t.Fatalf("--force: %+v", r)
	}
	if got := readFile(out); !bytes.Equal(got, data) {
		t.Fatal("forced output differs")
	}
	expectCode(t, h.run("", nil, "open", link, "-o", dst), exitUsage, "is a directory")
	// To stdout.
	if r := h.run("", nil, "open", link, "-o", "-"); r.code != 0 || r.stdout != string(data) {
		t.Fatalf("stdout: code %d len %d", r.code, len(r.stdout))
	}
	// No temp files left behind.
	ents, _ := os.ReadDir(dst)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".hush-") {
			t.Fatalf("leftover %s", e.Name())
		}
	}
}

func TestFileOneTimePasswordAndEmpty(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	src, dst := t.TempDir(), t.TempDir()
	data := []byte("small file")
	path := writeFile(t, src, "a.txt", data)
	link := h.mustSend("file-pw\n", nil, "--file", path, "--password-stdin")
	out := filepath.Join(dst, "a.txt")
	if r := h.run("", map[string]string{"HUSH_PASSWORD": "file-pw"}, "open", link, "-o", out); r.code != 0 {
		t.Fatalf("open: %+v", r)
	}
	if got := readFile(out); !bytes.Equal(got, data) {
		t.Fatal("content")
	}
	expectCode(t, h.run("", map[string]string{"HUSH_PASSWORD": "file-pw"}, "open", link, "-o", out+"2"), exitServer, "not found")

	empty := writeFile(t, src, "empty.bin", nil)
	link = h.mustSend("", nil, "--file", empty)
	if r := h.run("", nil, "open", link, "-o", filepath.Join(dst, "e")); r.code != 0 {
		t.Fatalf("empty: %+v", r)
	}
	if st, _ := os.Stat(filepath.Join(dst, "e")); st == nil || st.Size() != 0 {
		t.Fatal("empty file")
	}
	expectCode(t, h.send("", nil, "--file", src), exitUsage, "not a regular file")
	expectCode(t, h.send("", nil, "--file", filepath.Join(src, "missing")), exitUsage, "no such file")
}

func TestSafeFileName(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"../../etc/passwd": "passwd", `..\..\boot.ini`: "boot.ini", "..": "", ".": "", "": "", "a\x00b": "",
		"evil\u202etxt.exe": "", "/": "", "ok name.pdf": "ok name.pdf", "dir/": "dir", "C:evil": "",
		strings.Repeat("a", 256): "", "\n": "", "  spaced  ": "spaced",
	} {
		if got := safeFileName(in); got != want {
			t.Errorf("safeFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTamperedCiphertextAndStream(t *testing.T) {
	t.Parallel()

	var tamperEnvelope, tamperStream bool
	wrap := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			body := rec.Body.Bytes()
			switch {
			case tamperEnvelope && strings.HasSuffix(r.URL.Path, "/open"):
				var m map[string]any
				if err := json.Unmarshal(body, &m); err != nil {
					http.Error(w, "test: upstream answer is not JSON: "+err.Error(), 500)
					return
				}
				ct, _ := m["ciphertext"].(string)
				if len(ct) < 4 {
					http.Error(w, "test: no ciphertext to tamper with", 500)
					return
				}
				i := len(ct) - 4
				c := byte('A')
				if ct[i] == 'A' {
					c = 'B'
				}
				m["ciphertext"] = ct[:i] + string(c) + ct[i+1:]
				body, _ = json.Marshal(m)
			case tamperStream && strings.HasSuffix(r.URL.Path, "/file") && r.Method == http.MethodGet && len(body) > 40:
				body = bytes.Clone(body)
				body[30] ^= 1
			}
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.Header().Del("Content-Length")
			w.WriteHeader(rec.Code)
			fakeWrite(w, body)
		})
	}
	h := newHarness(t, nil, wrap)
	link := h.mustSend("integrity", nil, "--one-time=false")
	tamperEnvelope = true
	expectCode(t, h.run("", nil, "open", link), exitCrypto, "decryption failed")
	tamperEnvelope = false

	src, dst := t.TempDir(), t.TempDir()
	path := writeFile(t, src, "f.bin", bytes.Repeat([]byte("z"), 5000))
	link = h.mustSend("", nil, "--file", path, "--one-time=false")
	tamperStream = true
	out := filepath.Join(dst, "f.bin")
	expectCode(t, h.run("", nil, "open", link, "-o", out), exitCrypto, "could not be decrypted")
	if _, err := os.Stat(out); err == nil {
		t.Fatal("tampered output was written")
	}
	ents, _ := os.ReadDir(dst)
	if len(ents) != 0 {
		t.Fatalf("leftovers: %v", ents)
	}
}

// ---- limits and policy ----

func TestServerLimits(t *testing.T) {
	t.Parallel()

	h := newHarness(t, func(c *config.Config) {
		c.Limits.MaxSecretBytes = 200
		c.Limits.MaxFileBytes = 1000
		c.Limits.AllowCustomExpiry = false
	}, nil)
	expectCode(t, h.send(strings.Repeat("x", 300), nil), exitUsage, "larger than this server allows")
	expectCode(t, h.send(strings.Repeat("x", 190), nil), exitUsage, "too large")
	big := writeFile(t, t.TempDir(), "big.bin", make([]byte, 2000))
	expectCode(t, h.send("", nil, "--file", big), exitUsage, "too large")
	expectCode(t, h.send("x", nil, "--expiration", "2h"), exitUsage, "not allowed by this server")
	if r := h.send("x", nil, "--expiration", "1w"); r.code != 0 {
		t.Fatalf("preset: %+v", r)
	}
	for _, r := range h.requests() {
		if r.Method == http.MethodPost && r.URL.Path == "/api/secrets" {
			if r.Header.Get("X-Hush-Client") == "" {
				t.Fatal("missing CSRF header")
			}
		}
	}

	custom := newHarness(t, func(c *config.Config) {
		c.Limits.MaxExpiry = config.Duration(48 * 3600e9)
		c.Limits.Expiries = []config.Duration{config.Duration(3600e9), config.Duration(86400e9)}
		c.Limits.DefaultExpiry = config.Duration(3600e9)
	}, nil)
	if r := custom.send("x", nil, "--expiration", "1d12h"); r.code != 0 {
		t.Fatalf("custom: %+v", r)
	}
	expectCode(t, custom.send("x", nil, "--expiration", "3d"), exitUsage, "not allowed")
	expectCode(t, custom.send("x", nil, "--expiration", "30s"), exitUsage, "not allowed")

	nofiles := newHarness(t, func(c *config.Config) { c.Files.Enabled = false }, nil)
	expectCode(t, nofiles.send("", nil, "--file", big), exitUsage, "does not accept files")

	ro := newHarness(t, func(c *config.Config) { c.ReadOnly = true }, nil)
	expectCode(t, ro.send("x", nil), exitUsage, "read-only")
}

// configPatch rewrites GET /api/config to add fields (simulating policy
// options) and can rewrite other answers.
func jsonPatch(path string, patch func(m map[string]any)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != path || r.Method != http.MethodGet {
				next.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			var m map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
				http.Error(w, "test: upstream answer is not JSON: "+err.Error(), 500)
				return
			}
			patch(m)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(rec.Code)
			fakeJSON(w, m)
		})
	}
}

// fakeWrite and fakeJSON send a fake or patched server answer. Write errors
// are ignored on purpose: the CLI under test may hang up (that is often the
// point), and the test checks what the CLI did, not the fake server.
func fakeWrite(w io.Writer, b []byte) { _, _ = w.Write(b) }
func fakeJSON(w io.Writer, m map[string]any) {
	b, err := json.Marshal(m) // decoded JSON always re-encodes
	if err != nil {
		panic(err)
	}
	fakeWrite(w, append(b, '\n'))
}

// fakeFlush flushes a fake server's partial answer (best effort, as above).
func fakeFlush(w http.ResponseWriter) { _ = http.NewResponseController(w).Flush() }

func TestPolicyForceOneTimeAndExpiry(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, jsonPatch("/api/config", func(m map[string]any) {
		m["policy"] = map[string]any{"minExpiry": 60, "forceExpiry": 86400, "defaultOneTime": true, "forceOneTime": true}
	}))
	expectCode(t, h.send("x", nil, "--one-time=false"), exitUsage, "only allows one-time")
	expectCode(t, h.send("x", nil, "--expiration", "1h"), exitUsage, "exactly 1d")
	if r := h.send("x", nil); r.code != 0 {
		t.Fatalf("defaults under policy: %+v", r)
	}
	if r := h.send("x", map[string]string{"HUSH_EXPIRATION": "1d", "HUSH_ONE_TIME": "true"}); r.code != 0 {
		t.Fatalf("matching explicit values: %+v", r)
	}

	def := newHarness(t, nil, jsonPatch("/api/config", func(m map[string]any) {
		m["policy"] = map[string]any{"defaultOneTime": false}
	}))
	link := def.mustSend("multi by default", nil)
	for range 2 {
		if r := def.run("", nil, "open", link); r.code != 0 {
			t.Fatalf("server default one-time=false not applied: %+v", r)
		}
	}
	expectCode(t, def.send("x", map[string]string{"HUSH_ONE_TIME": "maybe"}), exitUsage, "not true or false")
}

func TestRecipientNotConfirmedIsRevoked(t *testing.T) {
	t.Parallel()

	var created string
	strip := func(next http.Handler) http.Handler {
		cfgPatch := jsonPatch("/api/config", func(m map[string]any) {
			if f, ok := m["features"].(map[string]any); ok {
				f["restrictedRecipients"] = true
			}
		})(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/api/secrets" {
				// An older server: ignores "recipient" (and API tokens).
				var m map[string]any
				if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
					http.Error(w, "test: create body is not JSON", 418)
					return
				}
				if m["recipient"] != "bob@example.com" || r.Header.Get("Authorization") != "Bearer tok-0123456789abcdef" {
					http.Error(w, "test: recipient/token not sent", 418)
					return
				}
				delete(m, "recipient")
				delete(m, "receipt")
				b, _ := json.Marshal(m)
				r.Body = io.NopCloser(bytes.NewReader(b))
				r.ContentLength = int64(len(b))
				r.Header.Del("Authorization")
				rec := httptest.NewRecorder()
				next.ServeHTTP(rec, r)
				var res map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &res); err == nil {
					created, _ = res["id"].(string)
				}
				w.WriteHeader(rec.Code)
				fakeWrite(w, rec.Body.Bytes())
				return
			}
			r.Header.Del("Authorization")
			cfgPatch.ServeHTTP(w, r)
		})
	}
	h := newHarness(t, nil, strip)
	// The env token is only sent to the configured server (HUSH_URL).
	tok := map[string]string{"HUSH_API_TOKEN": "tok-0123456789abcdef", "HUSH_URL": h.ts.URL}
	r := h.send("for bob only", tok, "--recipient", "bob@example.com")
	expectCode(t, r, exitServer, "did not confirm the recipient")
	if r.stdout != "" || created == "" {
		t.Fatalf("a link was printed or nothing was created: %+v", r)
	}
	if _, err := h.st.Get(context.Background(), store.KindSecret, created); err == nil {
		t.Fatal("unconfirmed restricted secret was not deleted")
	}
	expectCode(t, h.send("x", nil, "--recipient", "bob@example.com"), exitUsage, "needs an API token")

	plain := newHarness(t, nil, nil)
	expectCode(t, plain.send("x", tok, "--recipient", "bob@example.com"), exitUsage, "does not support restricted recipients")
}

func TestRestrictedOrAuthSecretsAreNotOpened(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link := h.mustSend("x", nil)
	id := strings.TrimPrefix(strings.Split(link, "#")[0], h.ts.URL+"/s/")
	// A front that reports the secret as restricted, proxying to the real server.
	front := httptest.NewServer(jsonPatch("/api/secrets/"+id, func(m map[string]any) { m["restricted"] = true })(proxyTo(h.ts.URL)))
	defer front.Close()
	l2 := strings.Replace(link, h.ts.URL, front.URL, 1)
	expectCode(t, runCLI(t, h.home, "", nil, "open", l2), exitCrypto, "requires signing in")
	// Not consumed.
	if r := h.run("", nil, "open", link); r.code != 0 || r.stdout != "x" {
		t.Fatalf("restricted refusal consumed the secret: %+v", r)
	}
}

func proxyTo(base string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequestWithContext(r.Context(), r.Method, base+r.URL.RequestURI(), r.Body) //nolint:gosec // G704: base is the test's own httptest server
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		req.Header = r.Header.Clone()
		res, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		defer func() { _ = res.Body.Close() }() // read side of a test proxy
		for k, v := range res.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body) // best effort, as fakeWrite
	})
}

func TestAuthRequiredAndRedirects(t *testing.T) {
	t.Parallel()

	h := newHarness(t, func(c *config.Config) {
		c.Addr, c.Auth.Enabled, c.Auth.Mock, c.Auth.RequireForCreate = "127.0.0.1:0", true, true, true
		c.PublicURL = "http://127.0.0.1:1" // config requires a loopback public_url for mock auth
	}, nil)
	expectCode(t, h.send("x", nil), exitCrypto, "401")

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/api/config", http.StatusFound)
	}))
	defer redir.Close()
	expectCode(t, runCLI(t, t.TempDir(), "x", nil, "send", "--url", redir.URL), exitServer, "unexpected redirect")

	dead := httptest.NewServer(nil)
	deadURL := dead.URL
	dead.Close()
	expectCode(t, runCLI(t, t.TempDir(), "x", nil, "send", "--url", deadURL), exitServer, "cannot reach")
	expectCode(t, runCLI(t, t.TempDir(), "", nil, "open", deadURL+"/s/AAAAAAAAAAAAAAAAAAAAAA#"+b64(make([]byte, 32))), exitServer, "cannot reach")
}

func TestNotReadyAndBadDownloadLocation(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	// Create a file secret but never upload it.
	c, _ := newClient(h.ts.URL, "")
	var res createSecretResp
	envlp := make([]byte, 2+12+16+10)
	envlp[0] = 1
	if err := c.call(context.Background(), request{method: http.MethodPost, path: "/api/secrets", json: createSecretReq{
		Ciphertext: b64(envlp), ExpiresIn: 3600, OneTime: true, HasFile: true, FileSize: 100}}, &res); err != nil {
		t.Fatal(err)
	}
	expectCode(t, h.run("", nil, "open", h.ts.URL+"/s/"+res.ID+"#"+b64(make([]byte, 32))), exitServer, "still being uploaded")

	// A download URL pointing elsewhere is refused.
	src := t.TempDir()
	path := writeFile(t, src, "f", []byte("data"))
	link := h.mustSend("", nil, "--file", path, "--one-time=false")
	front := httptest.NewServer(func() http.Handler {
		p := proxyTo(h.ts.URL)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/open") {
				p.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			p.ServeHTTP(rec, r)
			var m map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
				http.Error(w, "test: upstream answer is not JSON", 500)
				return
			}
			m["downloadUrl"] = "https://evil.example/steal"
			fakeJSON(w, m)
		})
	}())
	defer front.Close()
	expectCode(t, runCLI(t, t.TempDir(), "", nil, "open", strings.Replace(link, h.ts.URL, front.URL, 1), "-o", filepath.Join(t.TempDir(), "o")), exitServer, "unexpected download location")
}

func TestAPITokenHandling(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Del("Authorization") // the server under test may not know API tokens yet
			next.ServeHTTP(w, r)
		})
	})
	tok := map[string]string{"HUSH_API_TOKEN": "tok-0123456789abcdef", "HUSH_URL": h.ts.URL}
	link := h.mustSend("t", tok, "--one-time=false")
	seen := func() (with, without int) {
		for _, r := range h.requests() {
			if r.Header.Get("Authorization") == "Bearer tok-0123456789abcdef" {
				with++
			} else {
				without++
			}
		}
		return
	}
	if w, _ := seen(); w == 0 {
		t.Fatal("token not sent on send")
	}
	h.mu.Lock()
	h.reqs = nil
	h.mu.Unlock()
	// Open against the configured server: token sent.
	if r := h.run("", tok, "open", link); r.code != 0 {
		t.Fatal(r)
	}
	if w, _ := seen(); w == 0 {
		t.Fatal("token not sent to its own server")
	}
	h.mu.Lock()
	h.reqs = nil
	h.mu.Unlock()
	// A link on another origin never receives the configured token.
	other := map[string]string{"HUSH_API_TOKEN": "tok-0123456789abcdef", "HUSH_URL": "https://hush.example.com"}
	if r := h.run("", other, "open", link); r.code != 0 {
		t.Fatal(r)
	}
	if w, _ := seen(); w != 0 {
		t.Fatal("token leaked to a foreign link origin")
	}
	// Plain http to a non-loopback host with a token is refused.
	expectCode(t, runCLI(t, t.TempDir(), "x", nil, "send", "--url", "http://hush.example.com", "--api-token", "tok"), exitUsage, "plain http")
}

func TestConfigFile(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	dir := filepath.Join(h.home, ".config", "hush")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := writeFile(t, dir, "config.yaml", []byte("url: "+h.ts.URL+"\nexpiration: 1d\none-time: false\n"))
	r := h.run("from config", nil, "send")
	if r.code != 0 {
		t.Fatalf("send with config: %+v", r)
	}
	link := strings.TrimSpace(r.stdout)
	for range 2 {
		if o := h.run("", nil, "open", link); o.code != 0 {
			t.Fatalf("one-time: false from config not applied: %+v", o)
		}
	}
	// Flags beat env beat the file.
	r = h.run("x", map[string]string{"HUSH_ONE_TIME": "true"}, "send")
	link = strings.TrimSpace(r.stdout)
	h.run("", nil, "open", link)
	expectCode(t, h.run("", nil, "open", link), exitServer, "not found")

	writeFile(t, dir, "config.yaml", []byte("url: x\nbogus: 1\n"))
	expectCode(t, h.run("x", nil, "send"), exitUsage, "bogus")
	expectCode(t, h.run("x", nil, "send", "--config", filepath.Join(h.home, "missing.yaml")), exitUsage, "missing.yaml")

	writeFile(t, dir, "config.yaml", []byte("url: "+h.ts.URL+"\napi-token: tok-0123456789abcdef\n"))
	if err := os.Chmod(cfg, 0o644); err != nil { //nolint:gosec // G302: the test needs a group/world-readable config to trigger the warning
		t.Fatal(err)
	}
	r = h.run("x", nil, "send")
	if !strings.Contains(r.stderr, "readable by other users") {
		t.Fatalf("no permission warning: %+v", r)
	}
	xdg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(xdg, "hush"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(xdg, "hush"), "config.yaml", []byte("url: "+h.ts.URL+"\n"))
	if r := runCLI(t, t.TempDir(), "xdg", map[string]string{"XDG_CONFIG_HOME": xdg}, "send"); r.code != 0 {
		t.Fatalf("XDG config: %+v", r)
	}
}

func TestUploadDetectsChangedFile(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	src := t.TempDir()
	path := writeFile(t, src, "grow.bin", []byte("12345"))
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }() // read-only
	c, _ := newClient(h.ts.URL, "")
	meta := fileMeta(6) // claims one byte more than the file has
	err = upload(context.Background(), c, "AAAAAAAAAAAAAAAAAAAAAA", "tok", f, meta, keysFor(t), 6+16, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "changed while it was being sent") {
		t.Fatalf("got %v", err)
	}
}

// testNamer returns a file namer with a random key.
func testNamer(t testing.TB) *blob.Namer {
	t.Helper()
	key := make([]byte, blob.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	n, err := blob.NewNamer(key)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
