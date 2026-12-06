package main

// Regression tests for the review6 error-handling findings (H3, M5, L8, M6
// client side): probes C1-C3 adapted to the fixed behaviour.

import (
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
)

// C1: -o into a directory that does not exist fails before anything is
// opened; the one-time text secret survives.
func TestOpenUnwritableOutputTextIsNotOpened(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link := h.mustSend("top secret", nil) // one-time by default
	out := filepath.Join(t.TempDir(), "no-such-dir", "out.txt")
	r := h.run("", nil, "open", link, "-o", out)
	expectCode(t, r, exitUsage, "Nothing was opened")
	if h.count("POST", "/open") != 0 {
		t.Fatal("the secret was opened")
	}
	if r2 := h.run("", nil, "open", link); r2.code != 0 || r2.stdout != "top secret" {
		t.Fatalf("second open: %+v", r2)
	}
}

// C2: the same for a one-time file (named by -o, or by the sender in an
// unwritable working directory).
func TestOpenUnwritableOutputFileIsNotOpened(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory (here an unwritable one).
	h := newHarness(t, nil, nil)
	data := make([]byte, 4096)
	_, _ = rand.Read(data)
	path := writeFile(t, t.TempDir(), "a.bin", data)
	link := h.mustSend("", nil, "--file", path)
	out := filepath.Join(t.TempDir(), "no-such-dir", "a.bin")
	expectCode(t, h.run("", nil, "open", link, "-o", out), exitUsage, "Nothing was opened")
	if h.count("POST", "/open") != 0 || h.count("GET", "/file") != 0 {
		t.Fatal("the secret was opened")
	}
	// The sender's name in the working directory: that directory must be writable.
	ro := t.TempDir()
	if err := os.Chmod(ro, 0o500); err != nil { //nolint:gosec // G302: a read-only test directory
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) }) //nolint:gosec // G302: let t.TempDir clean up
	if f, err := os.CreateTemp(ro, "probe"); err == nil {
		_ = f.Close()
		t.Skip("running with privileges that ignore directory permissions")
	}
	t.Chdir(ro)
	expectCode(t, h.run("", nil, "open", link), exitUsage, "Nothing was opened")
	t.Chdir(t.TempDir())
	if r := h.run("", nil, "open", link); r.code != 0 {
		t.Fatalf("second open: %+v", r)
	}
	if got := readFile("a.bin"); string(got) != string(data) {
		t.Fatal("saved file differs")
	}
}

// failingDisk makes writes to the temp file fail like a full disk.
func failingDisk(t *testing.T) {
	filesFor(t).tmpWriter = func(*os.File) io.Writer { return enospcWriter{} }
}

type enospcWriter struct{}

func (enospcWriter) Write([]byte) (int, error) {
	return 0, &os.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC}
}

// H3: a text secret that cannot be written after it was burned is printed
// to stdout instead, and the message says it was destroyed.
func TestOpenTextWriteFailureFallsBackToStdout(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link := h.mustSend("top secret", nil)
	failingDisk(t)
	out := filepath.Join(t.TempDir(), "out.txt")
	r := h.run("", nil, "open", link, "-o", out)
	expectCode(t, r, exitUsage, "printed to stdout instead")
	if r.stdout != "top secret" || !strings.Contains(r.stderr, "has been destroyed") || !strings.Contains(r.stderr, "no space left") {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a partial file was left")
	}
	// Multi-view: the message says it can be opened again.
	h2 := newHarness(t, nil, nil)
	link = h2.mustSend("again", nil, "--one-time=false")
	r = h2.run("", nil, "open", link, "-o", filepath.Join(t.TempDir(), "o.txt"))
	if r.code != exitUsage || r.stdout != "again" || !strings.Contains(r.stderr, "was not destroyed") {
		t.Fatalf("%+v", r)
	}
}

// L8: a disk-full write during a one-time file download says the secret
// was destroyed (multi-view: that it can be opened again).
func TestOpenFileDiskFullSaysWhetherDestroyed(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	path := writeFile(t, t.TempDir(), "a.bin", []byte("file contents"))
	oneTime := h.mustSend("", nil, "--file", path)
	multi := h.mustSend("", nil, "--file", path, "--one-time=false")
	failingDisk(t)
	dir := t.TempDir()
	r := h.run("", nil, "open", oneTime, "-o", filepath.Join(dir, "x.bin"))
	expectCode(t, r, exitUsage, "no space left on device")
	if !strings.Contains(r.stderr, "has been destroyed on the server and was not saved") {
		t.Fatalf("%+v", r)
	}
	r = h.run("", nil, "open", multi, "-o", filepath.Join(dir, "y.bin"))
	expectCode(t, r, exitUsage, "was not destroyed: open the link again")
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("left behind: %v", ents)
	}
}

// C3: the server refuses an upload early (507) while the CLI is still
// streaming: the server's error is reported, not "file changed".
func TestUploadEarlyRejectIsNotMaskedAsFileChange(t *testing.T) {
	t.Parallel()

	h := newHarness(t, func(c *config.Config) { c.Limits.MaxFileBytes = 64 << 20 }, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				_, _ = io.CopyN(io.Discard, r.Body, 1024)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusInsufficientStorage)
				fakeWrite(w, []byte(`{"error":"storage is full; try again later","code":"storage_full"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	data := make([]byte, 8<<20)
	_, _ = rand.Read(data)
	path := writeFile(t, t.TempDir(), "big.bin", data)
	r := h.send("", nil, "--file", path)
	expectCode(t, r, exitServer, "storage_full")
	if strings.Contains(r.stderr, "changed while it was being sent") {
		t.Fatalf("masked: %+v", r)
	}
}

// failPuts answers the first n uploads with a fake error (lost: the upload
// reaches the server, but its answer is replaced).
func failPuts(n int32, status int, code, retryAfter string, lost bool, count *atomic.Int32) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPut || count.Add(1) > n {
				next.ServeHTTP(w, r)
				return
			}
			if lost {
				next.ServeHTTP(httptest.NewRecorder(), r)
			} else {
				_, _ = io.Copy(io.Discard, r.Body)
			}
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fakeWrite(w, []byte(`{"error":"injected","code":"`+code+`"}`))
		})
	}
}

// M6: uploads are retried with the same token after transient failures,
// honouring Retry-After, and an already_uploaded answer to a retry (the
// first attempt arrived, its answer was lost) counts as success.
func TestUploadRetriesTransientFailures(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		status     int
		code, ra   string
		lost       bool
		wantSleeps int
	}{
		{"503", http.StatusServiceUnavailable, "unavailable", "3", false, 1},
		{"upload_in_progress", http.StatusConflict, "upload_in_progress", "2", false, 1},
		{"lost answer", http.StatusBadGateway, "", "", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sleeps := fakeSleep(t)
			var n atomic.Int32
			h := newHarness(t, nil, failPuts(1, tc.status, tc.code, tc.ra, tc.lost, &n))
			path := writeFile(t, t.TempDir(), "a.bin", []byte("retried file"))
			link := h.mustSend("", nil, "--file", path)
			if got := sleeps(); len(got) != tc.wantSleeps || (tc.ra != "" && got[0].String() != tc.ra+"s") {
				t.Fatalf("sleeps %v", got)
			}
			dir := t.TempDir()
			if r := h.run("", nil, "open", link, "-o", filepath.Join(dir, "a.bin")); r.code != 0 {
				t.Fatalf("open: %+v", r)
			}
			if string(readFile(filepath.Join(dir, "a.bin"))) != "retried file" {
				t.Fatal("content differs")
			}
		})
	}
}

// Definite refusals are not retried; 408 too_slow is explained.
func TestUploadDefiniteFailuresAreNotRetried(t *testing.T) {
	t.Parallel()

	sleeps := fakeSleep(t)
	var n atomic.Int32
	h := newHarness(t, nil, failPuts(10, http.StatusRequestTimeout, "too_slow", "", false, &n))
	path := writeFile(t, t.TempDir(), "a.bin", []byte("slow"))
	expectCode(t, h.send("", nil, "--file", path), exitServer, "too slow for this server")
	if n.Load() != 1 || len(sleeps()) != 0 {
		t.Fatalf("puts %d sleeps %v", n.Load(), sleeps())
	}
	// A persistent outage gives up after maxUploadAttempts.
	var m atomic.Int32
	h2 := newHarness(t, nil, failPuts(100, http.StatusServiceUnavailable, "unavailable", "1", false, &m))
	expectCode(t, h2.send("", nil, "--file", path), exitServer, "unavailable")
	if m.Load() != maxUploadAttempts {
		t.Fatalf("puts %d", m.Load())
	}
}

// The responder's file upload is retried the same way.
func TestRespondFileUploadIsRetried(t *testing.T) {
	t.Parallel()

	sleeps := fakeSleep(t)
	var n atomic.Int32
	h := newHarness(t, nil, failPuts(1, http.StatusServiceUnavailable, "unavailable", "1", false, &n))
	link, keyPath := h.mustCreateRequest("a file please")
	path := writeFile(t, t.TempDir(), "reply.bin", []byte("the reply"))
	if r := h.run(link+"\n", nil, "respond", "-", "--file", path); r.code != 0 {
		t.Fatalf("respond: %+v", r)
	}
	if len(sleeps()) != 1 || n.Load() != 2 {
		t.Fatalf("puts %d sleeps %v", n.Load(), sleeps())
	}
	out := filepath.Join(t.TempDir(), "got.bin")
	if r := h.request("", nil, "fetch", "--key", keyPath, "-o", out); r.code != 0 || string(readFile(out)) != "the reply" {
		t.Fatalf("fetch: %+v", r)
	}
}

// M6 against a server that reports "fulfilling" (patched answers): the
// requester is told the reply is still uploading and fetch waits; the
// responder is told a reply is in progress.
func TestFulfillingStatusIsUnderstood(t *testing.T) {
	t.Parallel()

	fulfilling := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/requests/") {
				jsonPatch(r.URL.Path, func(m map[string]any) {
					m["status"] = "fulfilling"
					if strings.HasSuffix(r.URL.Path, "/response") {
						m["secretId"], m["ephemeralPublicKey"] = nil, nil
					}
				})(next).ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	h := newHarness(t, nil, fulfilling)
	link, keyPath := h.mustCreateRequest("x")
	r := h.request("", nil, "status", "--key", keyPath)
	if r.code != 0 || !strings.Contains(r.stdout, "status: fulfilling") || !strings.Contains(r.stderr, "still being uploaded") {
		t.Fatalf("status: %+v", r)
	}
	expectCode(t, h.request("", nil, "fetch", "--key", keyPath), exitPending, "still being uploaded")
	if h.count("POST", "/open") != 0 {
		t.Fatal("fetch opened something")
	}
	fakeSleep(t)
	r = h.request("", nil, "status", "--key", keyPath, "--wait", "--interval", "1s", "--timeout", "3s")
	expectCode(t, r, exitPending, "did not finish uploading")
	if !strings.Contains(r.stdout, "status: fulfilling") {
		t.Fatalf("wait: %+v", r)
	}
	expectCode(t, h.respond(link, "another reply"), exitClosed, "still being uploaded")
	if h.count("POST", "/response") != 0 {
		t.Fatal("a second reply was posted")
	}
}

// M6 end to end with the real server: a reply whose file never arrives, and
// that cannot be withdrawn either, leaves the request "fulfilling" (not
// "fulfilled"); the requester cannot fetch yet and no one else can answer.
func TestFileReplyWithoutFileIsFulfilling(t *testing.T) {
	t.Parallel()

	var n atomic.Int32
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return refuseDeletes(failPuts(100, http.StatusBadRequest, "bad_request", "", false, &n)(next))
	})
	link, keyPath := h.mustCreateRequest("a file please")
	path := writeFile(t, t.TempDir(), "reply.bin", []byte("never arrives"))
	expectCode(t, h.run(link+"\n", nil, "respond", "-", "--file", path), exitServer, "the request reopens")
	r := h.request("", nil, "status", "--key", keyPath)
	if r.code != 0 || !strings.Contains(r.stdout, "status: fulfilling") {
		t.Fatalf("status: %+v", r)
	}
	expectCode(t, h.request("", nil, "fetch", "--key", keyPath), exitPending, "still being uploaded")
	expectCode(t, h.respond(link, "text instead"), exitClosed, "still being uploaded")
}

// L8: Ctrl-C exits 130, whatever the command was doing.
func TestInterruptExitCode(t *testing.T) {
	t.Parallel()

	if exitInterrupted != 130 {
		t.Fatal(exitInterrupted)
	}
	if !strings.Contains(usageText, "130 interrupted") {
		t.Fatal("help does not document exit 130")
	}
}

// H3 for request fetch: an unwritable -o fails before the one-time reply
// is opened.
func TestFetchUnwritableOutputIsNotOpened(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link, keyPath := h.mustCreateRequest("x")
	if r := h.respond(link, "the answer"); r.code != 0 {
		t.Fatalf("respond: %+v", r)
	}
	out := filepath.Join(t.TempDir(), "missing", "reply.txt")
	expectCode(t, h.request("", nil, "fetch", "--key", keyPath, "-o", out), exitUsage, "Nothing was opened")
	if h.count("POST", "/open") != 0 {
		t.Fatal("the reply was opened")
	}
	if r := h.request("", nil, "fetch", "--key", keyPath); r.code != 0 || r.stdout != "the answer" {
		t.Fatalf("fetch: %+v", r)
	}
}
