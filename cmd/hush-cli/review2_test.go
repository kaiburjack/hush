package main

// Regression tests for the second CLI review: a wrong password no longer
// destroys a one-time secret, SIGTERM/SIGHUP and Ctrl-C clean up and say what
// is lost, send follows the server's default expiry and refuses links that
// would be dead, uploads retry and clean up, decrypted JSON is read exactly
// like the web app reads it, raw files never go to a terminal, and secrets on
// the command line are warned about.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

// fakeTerminal makes stdin a terminal whose password prompt answers with
// answers in turn ("" once they run out); it returns the prompt count.
func fakeTerminal(t *testing.T, answers ...string) func() int {
	t.Helper()
	s := seamsFor(t)
	s.isTTY = func(io.Reader) bool { return true }
	var mu sync.Mutex
	n := 0
	s.prompt = func(io.Reader, io.Writer) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		n++
		if n <= len(answers) {
			return answers[n-1], nil
		}
		return "", nil
	}
	return func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

// patchStatus rewrites the answers to secret status lookups.
func patchStatus(patch func(m map[string]any)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/secrets/") && strings.Count(r.URL.Path, "/") == 3 {
				jsonPatch(r.URL.Path, patch)(next).ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// refuseDeletes answers every DELETE of a secret with 503.
func refuseDeletes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/secrets/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			fakeWrite(w, []byte(`{"error":"injected","code":"unavailable"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- 1: a wrong password is asked for again; the opened secret stays in memory ----

func TestWrongPasswordIsAskedAgain(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		prefetch bool
		env      string // HUSH_PASSWORD
		answers  []string
		prompts  int
	}{
		// Prefetch off: the password is asked for after opening.
		{"prefetch off", false, "", []string{"typo", "hunter2"}, 2},
		// Prefetch on: asked before opening, and again after a wrong one.
		{"prefetch on", true, "", []string{"typo", "hunter2"}, 2},
		// A wrong HUSH_PASSWORD on a terminal: asked for, instead of lost.
		{"wrong HUSH_PASSWORD, prefetch on", true, "Hunter2", []string{"hunter2"}, 1},
		{"wrong HUSH_PASSWORD, prefetch off", false, "Hunter2", []string{"hunter2"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			prompts := fakeTerminal(t, tc.answers...)
			f := &prefetchFake{}
			var wrap func(http.Handler) http.Handler
			if !tc.prefetch {
				wrap = f.wrap(false)
			}
			h := newHarness(t, nil, wrap)
			link := h.mustSend("pw secret", map[string]string{"HUSH_PASSWORD": "hunter2"}) // one-time
			var envs map[string]string
			if tc.env != "" {
				envs = map[string]string{"HUSH_PASSWORD": tc.env}
			}
			r := h.run("", envs, "open", link)
			if r.code != 0 || r.stdout != "pw secret" || prompts() != tc.prompts {
				t.Fatalf("%+v (prompted %d)", r, prompts())
			}
			if h.count("POST", "/open") != 1 {
				t.Fatalf("opened %d times", h.count("POST", "/open"))
			}
			if !strings.Contains(r.stderr, "is wrong") || !strings.Contains(r.stderr, "kept in memory") {
				t.Fatalf("no retry hint: %q", r.stderr)
			}
		})
	}
}

func TestWrongPasswordTriesAreBounded(t *testing.T) {
	t.Parallel()

	prompts := fakeTerminal(t, "a", "b", "c", "d", "e", "f", "g")
	h := newHarness(t, nil, nil)
	link := h.mustSend("pw secret", map[string]string{"HUSH_PASSWORD": "hunter2"})
	r := h.run("", nil, "open", link)
	expectCode(t, r, exitCrypto, "The one-time secret has now been destroyed")
	if prompts() != maxPasswordTries {
		t.Fatalf("prompted %d times", prompts())
	}
	// Giving up (an empty line) ends at once, saying the secret is gone.
	fakeTerminal(t, "typo") // then ""
	h2 := newHarness(t, nil, nil)
	link2 := h2.mustSend("pw secret", map[string]string{"HUSH_PASSWORD": "hunter2"})
	expectCode(t, h2.run("", nil, "open", link2), exitUsage, "no password entered. The one-time secret has now been destroyed")
}

// Non-interactive password sources fail at once (no prompt), saying that
// the one-time secret is gone.
func TestWrongPasswordWithoutTerminal(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link := h.mustSend("pw secret", map[string]string{"HUSH_PASSWORD": "hunter2"})
	expectCode(t, h.run("", map[string]string{"HUSH_PASSWORD": "Hunter2"}, "open", link), exitCrypto, "has now been destroyed")

	// --password-stdin used up stdin: no prompt even on a terminal.
	prompts := fakeTerminal(t, "hunter2")
	link = h.mustSend("pw secret", map[string]string{"HUSH_PASSWORD": "hunter2"})
	expectCode(t, h.run("Hunter2\n", nil, "open", link, "--password-stdin"), exitCrypto, "has now been destroyed")
	if prompts() != 0 {
		t.Fatalf("prompted %d times", prompts())
	}
}

// The status lookup did not report the password: it is asked for (or read
// from its source) after opening, instead of failing with the secret burnt.
func TestPasswordTheStatusDidNotReport(t *testing.T) {
	t.Parallel()

	hide := patchStatus(func(m map[string]any) { m["passwordProtected"] = false })
	h := newHarness(t, nil, hide)
	pw := map[string]string{"HUSH_PASSWORD": "hunter2"}

	link := h.mustSend("pw secret", pw)
	if r := h.run("hunter2\n", nil, "open", link, "--password-stdin"); r.code != 0 || r.stdout != "pw secret" {
		t.Fatalf("--password-stdin: %+v", r)
	}
	link = h.mustSend("pw secret", pw)
	if r := h.run("", pw, "open", link); r.code != 0 || r.stdout != "pw secret" {
		t.Fatalf("HUSH_PASSWORD: %+v", r)
	}
	prompts := fakeTerminal(t, "hunter2")
	link = h.mustSend("pw secret", pw)
	if r := h.run("", nil, "open", link); r.code != 0 || r.stdout != "pw secret" || prompts() != 1 {
		t.Fatalf("prompt: %+v (prompted %d)", r, prompts())
	}
}

// ---- 2 and 3: interrupted downloads clean up and say what is lost ----

// stallAfter serves the first n bytes of every file download, then stalls
// until the client goes away; reached is called once the bytes are out.
func stallAfter(n int, reached func()) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/file") {
				next.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(&stallWriter{ResponseWriter: w, ctx: r.Context(), left: n, reached: reached}, r)
		})
	}
}

type stallWriter struct {
	http.ResponseWriter
	ctx     context.Context
	left    int
	reached func()
	once    sync.Once
}

func (s *stallWriter) Write(p []byte) (int, error) {
	if len(p) <= s.left {
		n, err := s.ResponseWriter.Write(p)
		s.left -= n
		return n, err
	}
	n, _ := s.ResponseWriter.Write(p[:s.left]) // a fake server: the client's view is what counts
	s.left = 0
	s.once.Do(func() {
		fakeFlush(s.ResponseWriter)
		if s.reached != nil {
			s.reached()
		}
	})
	<-s.ctx.Done()
	return n, s.ctx.Err()
}

// stallBytes: two encrypted chunks (of bigFile's four), so decrypted data
// is on disk when the download stalls.
const stallBytes = 2 * (hushcrypto.DefaultChunkSize + hushcrypto.TagSize)

func bigFile(t *testing.T) string {
	t.Helper()
	data := make([]byte, 4*hushcrypto.DefaultChunkSize)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	return writeFile(t, t.TempDir(), "big.bin", data)
}

func partFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, ".hush-*.part"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestInterruptedOneTimeDownloadSaysDestroyed(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := newHarness(t, nil, stallAfter(stallBytes, cancel))
	link := h.mustSend("", nil, "--file", bigFile(t)) // one-time
	dir := t.TempDir()
	r := runCLIContext(ctx, t, h.home, "", nil, "open", link, "-o", filepath.Join(dir, "out.bin"))
	expectCode(t, r, exitInterrupted, "interrupted during the download")
	if !strings.Contains(r.stderr, "it is destroyed") {
		t.Fatalf("no destroyed note: %q", r.stderr)
	}
	if got := listDir(t, dir); len(got) != 0 {
		t.Fatalf("left behind: %v", got)
	}
}

func TestStopSignals(t *testing.T) {
	t.Parallel()

	for _, want := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		found := false
		for _, s := range stopSignals {
			found = found || s == want
		}
		if !found {
			t.Errorf("%v does not stop the CLI cleanly", want)
		}
	}
}

// ---- 4, 5: send's expiry default and links URL ----

// recordCreates keeps the expiresIn of every secret created.
func recordCreates(got *[]int64, mu *sync.Mutex) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/api/secrets" {
				body, _ := io.ReadAll(r.Body)
				var req struct {
					ExpiresIn int64 `json:"expiresIn"`
				}
				_ = json.Unmarshal(body, &req)
				mu.Lock()
				*got = append(*got, req.ExpiresIn)
				mu.Unlock()
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
			next.ServeHTTP(w, r)
		})
	}
}

func TestSendUsesServerDefaultExpiry(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var got []int64
	// Presets without 1h and no custom expiries: 1h would be refused.
	h := newHarness(t, func(c *config.Config) {
		c.Limits.Expiries = []config.Duration{config.Duration(24 * time.Hour), config.Duration(7 * 24 * time.Hour)}
		c.Limits.DefaultExpiry = config.Duration(7 * 24 * time.Hour)
		c.Limits.AllowCustomExpiry = false
	}, recordCreates(&got, &mu))
	h.mustSend("x", nil)
	h.mustSend("x", nil, "--expiration", "1d")
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0] != 7*86400 || got[1] != 86400 {
		t.Fatalf("expiresIn %v", got)
	}
}

func TestSendRefusesLinksURLWithQueryOrFragment(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	for _, u := range []string{"/?lang=de", "/?", "/#", "/#x"} {
		r := h.run("x", nil, "send", "--url", h.ts.URL+u, "--api", h.ts.URL)
		expectCode(t, r, exitUsage, "without credentials, query or fragment")
		if h.count("POST", "/api/secrets") != 0 {
			t.Fatalf("%s: a secret was created", u)
		}
	}
	// The same for request links.
	expectCode(t, h.request("", nil, "create", "--url", h.ts.URL+"/?x=1", "--api", h.ts.URL, "--label", "l", "--key-out", filepath.Join(t.TempDir(), "k.json")),
		exitUsage, "query or fragment")
}

// ---- 6: prefetch off and a read-only working directory ----

func readOnlyDir(t *testing.T) string {
	t.Helper()
	ro := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) }) //nolint:gosec // G302: let t.TempDir clean up
	if f, err := os.CreateTemp(ro, "probe"); err == nil {
		_ = f.Close()
		t.Skip("running with privileges that ignore directory permissions")
	}
	return ro
}

var savedRe = regexp.MustCompile(`Saved (.+) \(`)

func TestPrefetchOffReadOnlyWorkingDirectory(t *testing.T) {
	// Not parallel: t.Chdir and t.Setenv (TMPDIR).
	f := &prefetchFake{}
	h := newHarness(t, nil, f.wrap(false))
	text := h.mustSend("just text", nil)
	data := []byte("file data")
	file := h.mustSend("", nil, "--file", writeFile(t, t.TempDir(), "f.txt", data))
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Chdir(readOnlyDir(t))

	// Text goes to stdout: the unwritable directory does not matter.
	if r := h.run("", nil, "open", text); r.code != 0 || r.stdout != "just text" {
		t.Fatalf("text: %+v", r)
	}
	// A file is saved in a private temporary directory instead.
	r := h.run("", nil, "open", file)
	if r.code != 0 || !strings.Contains(r.stderr, "working directory is not writable") {
		t.Fatalf("file: %+v", r)
	}
	m := savedRe.FindStringSubmatch(r.stderr)
	if len(m) < 2 || !strings.HasPrefix(m[1], tmp) || filepath.Base(m[1]) != "f.txt" {
		t.Fatalf("saved where? %q", r.stderr)
	}
	if got := readFile(m[1]); !bytes.Equal(got, data) {
		t.Fatalf("content %q", got)
	}
	for _, p := range []string{m[1], filepath.Dir(m[1])} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s is not private: %v %v", p, fi.Mode(), err)
		}
	}
}

// ---- 7: uploads retry outcome_unknown and clean up after a failure ----

func TestUploadRetriesOutcomeUnknown(t *testing.T) {
	t.Parallel()

	sleeps := fakeSleep(t)
	var n atomic.Int32
	// The first upload arrives, but the answer is 503 outcome_unknown; the
	// retry gets 409 already_uploaded: success.
	h := newHarness(t, nil, failPuts(1, http.StatusServiceUnavailable, "outcome_unknown", "1", true, &n))
	link := h.mustSend("", nil, "--file", writeFile(t, t.TempDir(), "a.bin", []byte("uploaded once")))
	if n.Load() != 2 || len(sleeps()) != 1 {
		t.Fatalf("puts %d sleeps %v", n.Load(), sleeps())
	}
	if h.count("DELETE", "") != 0 {
		t.Fatal("the uploaded secret was deleted")
	}
	out := filepath.Join(t.TempDir(), "a.bin")
	if r := h.run("", nil, "open", link, "-o", out); r.code != 0 || string(readFile(out)) != "uploaded once" {
		t.Fatalf("open: %+v", r)
	}
}

func TestFailedUploadDeletesPendingSecret(t *testing.T) {
	t.Parallel()

	var n atomic.Int32
	h := newHarness(t, nil, failPuts(100, http.StatusBadRequest, "bad_request", "", false, &n))
	r := h.send("", nil, "--file", writeFile(t, t.TempDir(), "a.bin", []byte("never arrives")), "--receipt=false")
	expectCode(t, r, exitServer, "The unfinished secret was deleted")
	var del *http.Request
	for _, q := range h.requests() {
		if q.Method == http.MethodDelete {
			del = q
		}
	}
	if del == nil || !strings.HasPrefix(del.URL.Path, "/api/secrets/") || del.Header.Get("X-Upload-Token") == "" {
		t.Fatalf("no DELETE with the upload token: %+v", del)
	}
	get, err := http.NewRequestWithContext(t.Context(), http.MethodGet, h.ts.URL+del.URL.Path, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(get)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("the pending secret is still there: %d", res.StatusCode)
	}

	// If it cannot be deleted, the message says so.
	var m atomic.Int32
	h2 := newHarness(t, nil, func(next http.Handler) http.Handler {
		return refuseDeletes(failPuts(100, http.StatusBadRequest, "bad_request", "", false, &m)(next))
	})
	r = h2.send("", nil, "--file", writeFile(t, t.TempDir(), "a.bin", []byte("never arrives")), "--receipt=false")
	expectCode(t, r, exitServer, "could not be deleted")
}

func TestFailedFileReplyIsWithdrawn(t *testing.T) {
	t.Parallel()

	var n atomic.Int32
	h := newHarness(t, nil, failPuts(100, http.StatusBadRequest, "bad_request", "", false, &n))
	link, keyPath := h.mustCreateRequest("a file please")
	path := writeFile(t, t.TempDir(), "reply.bin", []byte("never arrives"))
	expectCode(t, h.run(link+"\n", nil, "respond", "-", "--file", path), exitServer, "the request is open again")
	if r := h.request("", nil, "status", "--key", keyPath); r.code != 0 || !strings.Contains(r.stdout, "status: open") {
		t.Fatalf("status: %+v", r)
	}
	if r := h.respond(link, "text instead"); r.code != 0 {
		t.Fatalf("second reply: %+v", r)
	}
}

// ---- 8: decrypted JSON is read with exact, unique names ----

func TestRequestTextTagsAreExact(t *testing.T) {
	t.Parallel()

	key := hushcrypto.NewLinkKey()
	seal := func(s string) string {
		env, _, err := hushcrypto.SealEnvelope([]byte(s), key, "")
		if err != nil {
			t.Fatal(err)
		}
		return hushcrypto.B64.EncodeToString(env)
	}
	if l, _, err := openSealedRequestTexts(seal(`{"v":1,"type":"text","text":"L","field":"label","hasNote":false}`), "", key); err != nil || l != "L" {
		t.Fatalf("valid label: %q %v", l, err)
	}
	for _, bad := range []string{
		`{"v":1,"type":"text","text":"L","FIELD":"label","HasNote":false}`,
		`{"v":1,"type":"text","text":"L","field":"note","Field":"label","hasNote":false}`,
		`{"v":1,"type":"text","text":"L","field":"label","field":"label","hasNote":false}`,
		`{"v":1,"type":"text","text":"L","field":"label","hasNote":null}`,
		`{"v":1,"type":"text","text":"L","field":"label","hasNote":0}`,
		"{\"v\":1,\"type\":\"text\",\"text\":\"L\xff\",\"field\":\"label\",\"hasNote\":false}",
	} {
		if _, _, err := openSealedRequestTexts(seal(bad), "", key); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestPayloadIsParsedStrictly(t *testing.T) {
	t.Parallel()

	p, err := parsePayloadStrict([]byte(`{"v":1,"type":"text","text":"a"}`))
	if tp, ok := p.(*hushcrypto.TextPayload); err != nil || !ok || tp.Text != "a" {
		t.Fatalf("%v %v", p, err)
	}
	for _, bad := range []string{
		"{\"v\":1,\"type\":\"text\",\"text\":\"a\xffb\"}",
		`{"v":1,"type":"text","text":"a","text":"b"}`,
		`{"v":1,"type":"text","text":"a","Text":"b"}`,
		`{"v":1,"type":"file","name":"a","Name":"b","mime":"x","size":1,"chunkSize":65536,"nonce":"AAAAAAAAAAA"}`,
		`{"v":1,"type":"text","text":"a"} {}`,
		`[1]`,
	} {
		if _, err := parsePayloadStrict([]byte(bad)); err == nil || !errors.Is(err, hushcrypto.ErrMalformed) {
			t.Errorf("accepted %q (%v)", bad, err)
		}
	}
	// End to end: a sender's payload with a duplicate name does not open.
	h := newHarness(t, nil, nil)
	link := craftText(t, h, `{"v":1,"type":"text","text":"shown","text":"hidden"}`)
	expectCode(t, h.run("", nil, "open", link), exitCrypto, "payload")
}

// craftText stores a text secret with the given payload JSON.
func craftText(t *testing.T, h *harness, payload string) string {
	t.Helper()
	key := hushcrypto.NewLinkKey()
	env, _, err := hushcrypto.SealEnvelope([]byte(payload), key, "")
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(createSecretReq{Ciphertext: hushcrypto.B64.EncodeToString(env), ExpiresIn: 3600, OneTime: true})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, h.ts.URL+"/api/secrets", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hush-Client", "cli")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || out.ID == "" {
		t.Fatalf("create: %d %v", res.StatusCode, err)
	}
	return h.ts.URL + "/s/" + out.ID + "#" + hushcrypto.B64.EncodeToString(key)
}

func TestKeyFileIsParsedStrictly(t *testing.T) {
	t.Parallel()

	exp := loadBrowserFixture(t).Export
	if _, err := parseRequestRecord([]byte(exp)); err != nil {
		t.Fatal(err)
	}
	body := strings.TrimSuffix(strings.TrimSpace(exp), "}")
	for name, bad := range map[string]string{
		"case variant":   body + `,"Label":"other"}`,
		"duplicate":      body + `,"label":"other"}`,
		"null flag":      body + `,"collected":null}`,
		"invalid UTF-8":  body + ",\"note\":\"\xff\"}",
		"vertical tab":   "\v" + exp,
		"trailing value": exp + "{}",
	} {
		if _, err := parseRequestRecord([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ---- 9: raw file bytes never go to a terminal ----

func TestFileToTerminalStdout(t *testing.T) {
	// Not parallel: t.Chdir: the prefetch-off case saves into the working directory.
	seamsFor(t).isTermW = func(io.Writer) bool { return true }
	h := newHarness(t, nil, nil)
	file := h.mustSend("", nil, "--file", writeFile(t, t.TempDir(), "f.bin", []byte("\x1b]0;evil\x07")))
	r := h.run("", nil, "open", file, "-o", "-")
	expectCode(t, r, exitUsage, "not written to a terminal")
	if h.count("POST", "/open") != 0 || r.stdout != "" {
		t.Fatalf("opened: %+v", r)
	}
	// Text is still printed (terminal-safe).
	text := h.mustSend("hello", nil)
	if rt := h.run("", nil, "open", text, "-o", "-"); rt.code != 0 || rt.stdout != "hello\n" {
		t.Fatalf("text: %+v", rt)
	}

	// Prefetch off: only known after opening, so the file is saved instead.
	f := &prefetchFake{}
	h2 := newHarness(t, nil, f.wrap(false))
	file = h2.mustSend("", nil, "--file", writeFile(t, t.TempDir(), "f.bin", []byte("raw")))
	dir := t.TempDir()
	t.Chdir(dir)
	r = h2.run("", nil, "open", file, "-o", "-")
	if r.code != 0 || r.stdout != "" || string(readFile(filepath.Join(dir, "f.bin"))) != "raw" {
		t.Fatalf("prefetch off: %+v", r)
	}
}

// ---- 10: secrets on the command line ----

const argvWarning = "visible to other local users"

func TestArgvLinkAndNoteWarnings(t *testing.T) {
	// Not parallel: t.Chdir: the file is saved into the working directory.
	h := newHarness(t, nil, nil)
	link := h.mustSend("x", nil, "--one-time=false")
	if r := h.run("", nil, "open", link); r.code != 0 || !strings.Contains(r.stderr, "link on the command line") {
		t.Fatalf("open LINK: %+v", r)
	}
	if r := h.run(link+"\n", nil, "open", "-"); r.code != 0 || strings.Contains(r.stderr, argvWarning) {
		t.Fatalf("open -: %+v", r)
	}
	path := writeFile(t, t.TempDir(), "f.txt", []byte("data"))
	r := h.send("", nil, "--file", path, "--note", "the note")
	if r.code != 0 || !strings.Contains(r.stderr, "--note on the command line") {
		t.Fatalf("--note: %+v", r)
	}
	// --note-file - reads the note from stdin, without a warning.
	r = h.send("note from stdin\n", nil, "--file", path, "--note-file", "-")
	if r.code != 0 || strings.Contains(r.stderr, argvWarning) {
		t.Fatalf("--note-file -: %+v", r)
	}
	t.Chdir(t.TempDir())
	if o := h.run(strings.TrimSpace(r.stdout)+"\n", nil, "open", "-"); o.code != 0 || !strings.Contains(o.stderr, "Note: note from stdin\n") {
		t.Fatalf("open: %+v", o)
	}
	expectCode(t, h.send("pw\n", nil, "--file", path, "--note-file", "-", "--password-stdin"), exitUsage, "both read stdin")
}
