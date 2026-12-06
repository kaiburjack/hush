package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The real binary with the process sandbox on (security.* default), as in
// production: every feature that touches files after startup must keep
// working. Linux enforces Landlock and seccomp (the startup line says so);
// elsewhere the sandbox is a no-op ("sandbox=off").
func TestSandboxedBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	if runtime.GOOS == "windows" {
		t.Skip("signals")
	}
	// Not parallel: the build is CPU-heavy and would slow down the timing-
	// sensitive parallel tests; sequential tests never overlap with them.

	bin := buildHush(t)
	dir := t.TempDir()
	cert, key, pool := selfSigned(t)
	for _, d := range []string{"data", "real-db", "log", "brand"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// database.path is a symlink into another directory: SQLite opens the
	// real file, and its -wal/-shm, there.
	writeTestFile(t, filepath.Join(dir, "real-db", "hush.db"), nil)
	if err := os.Symlink(filepath.Join(dir, "real-db", "hush.db"), filepath.Join(dir, "data", "hush.db")); err != nil {
		t.Fatal(err)
	}
	logo := []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`)
	writeTestFile(t, filepath.Join(dir, "brand", "logo.svg"), logo)
	cfgPath := filepath.Join(dir, "hush.yaml")
	writeTestFile(t, cfgPath, fmt.Appendf(nil, `addr: "127.0.0.1:0"
tls: {cert: %q, key: %q}
database: {driver: sqlite, path: %q}
files: {enabled: true, driver: disk, dir: %q, min_free_bytes: 1}
audit: {enabled: true, output: %q}
metrics: {enabled: true, addr: "127.0.0.1:0"}
theme: {assets_dir: %q, logo_url: /branding/logo.svg}
auth: {require_for_create: false}
rate_limit: {enabled: false}
http: {shutdown_delay: 0s, shutdown_drain: 0s}
`, cert, key, filepath.Join(dir, "data", "hush.db"), filepath.Join(dir, "data", "files"),
		filepath.Join(dir, "log", "audit.ndjson"), filepath.Join(dir, "brand")))

	h := runHush(t, bin, cfgPath, nil)
	addr, metricsAddr := h.addr, h.metricsAddr
	checkSandbox(t, h.sandbox)

	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	base := "https://" + addr
	call := func(method, path string, body []byte, hdr ...string) (int, []byte) {
		t.Helper()
		req, rerr := http.NewRequestWithContext(t.Context(), method, base+path, bytes.NewReader(body))
		if rerr != nil {
			t.Fatal(rerr)
		}
		req.Header.Set("X-Hush-Client", "1")
		req.Header.Set("Content-Type", "application/json")
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		res, derr := c.Do(req)
		if derr != nil {
			t.Fatalf("%s %s: %v", method, path, derr)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, b
	}

	// Concurrent readiness checks open new SQLite reader connections, after
	// the sandbox, through the symlinked database path.
	var wg sync.WaitGroup
	codes := make(chan int, 64)
	for range cap(codes) {
		wg.Go(func() {
			req, _ := http.NewRequestWithContext(t.Context(), "GET", base+"/healthz", nil)
			res, derr := c.Do(req)
			if derr != nil {
				codes <- 0
				return
			}
			_ = res.Body.Close()
			codes <- res.StatusCode
		})
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != 200 {
			t.Fatalf("healthz %d (a reader connection could not open the database?)\n%s", code, h.log.String())
		}
	}

	// A text secret (SQLite WAL), then a file secret (disk store) end to end.
	body, err := json.Marshal(createSecret{Ciphertext: randEnvelope(64), ExpiresIn: 3600})
	if err != nil {
		t.Fatal(err)
	}
	code, b := call("POST", "/api/secrets", body)
	var created struct {
		ID          string `json:"id"`
		UploadToken string `json:"uploadToken"`
	}
	if code != 201 || json.Unmarshal(b, &created) != nil {
		t.Fatalf("create %d %s", code, b)
	}
	if oc, ob := call("POST", "/api/secrets/"+created.ID+"/open", nil); oc != 200 {
		t.Fatalf("open %d %s", oc, ob)
	}
	payload := bytes.Repeat([]byte("f"), 100_000)
	if body, err = json.Marshal(createSecret{Ciphertext: randEnvelope(64), ExpiresIn: 3600, HasFile: true, FileSize: len(payload)}); err != nil {
		t.Fatal(err)
	}
	if code, b = call("POST", "/api/secrets", body); code != 201 || json.Unmarshal(b, &created) != nil {
		t.Fatalf("create file %d %s", code, b)
	}
	if uc, ub := call("PUT", "/api/secrets/"+created.ID+"/file", payload, "X-Upload-Token", created.UploadToken); uc != 204 {
		t.Fatalf("upload %d %s", uc, ub)
	}
	code, b = call("POST", "/api/secrets/"+created.ID+"/open", nil)
	var opened struct {
		DownloadURL   string `json:"downloadUrl"`
		DownloadToken string `json:"downloadToken"`
	}
	if code != 200 || json.Unmarshal(b, &opened) != nil {
		t.Fatalf("open file %d %s", code, b)
	}
	if code, got := call("GET", opened.DownloadURL, nil, "X-Download-Token", opened.DownloadToken); code != 200 || !bytes.Equal(got, payload) {
		t.Fatalf("download %d (%d bytes)", code, len(got))
	}

	// Branding (theme.assets_dir) and the metrics listener (/proc reads).
	if code, got := call("GET", "/branding/logo.svg", nil); code != 200 || !bytes.Equal(got, logo) {
		t.Fatalf("branding %d %q", code, got)
	}
	mreq, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+metricsAddr+"/metrics", nil)
	mres, err := http.DefaultClient.Do(mreq)
	if err != nil {
		t.Fatal(err)
	}
	metrics, _ := io.ReadAll(mres.Body)
	_ = mres.Body.Close()
	if mres.StatusCode != 200 || !bytes.Contains(metrics, []byte("hush_")) {
		t.Fatalf("metrics %d", mres.StatusCode)
	}
	if runtime.GOOS == "linux" {
		for _, m := range []string{"process_open_fds ", "process_start_time_seconds ", "process_max_fds "} {
			if !bytes.Contains(metrics, []byte("\n"+m)) {
				t.Errorf("metrics lack %s(the process collector could not read /proc)", m)
			}
		}
	}

	// A graceful shutdown (signal in, store and audit log closed) exits 0.
	h.stop(t)
	audit, err := os.ReadFile(filepath.Join(dir, "log", "audit.ndjson")) //nolint:gosec // G304: the test's own file
	if err != nil || !bytes.Contains(audit, []byte("secret.created")) {
		t.Errorf("audit log: %v %q", err, audit)
	}
}

// audit.output /dev/stdout is the stdout stream, whatever stdout is: a
// pipe (Docker), a socket (journald) or a regular file (a shell redirect).
// Opening /dev/stdout fails for a socket, and the sandbox must neither fail
// on it nor grant /dev.
func TestSandboxedBinaryAuditStdout(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	if runtime.GOOS == "windows" {
		t.Skip("signals")
	}
	// Not parallel: see TestSandboxedBinary.

	bin := buildHush(t)
	for _, kind := range []string{"pipe", "socket", "file"} {
		t.Run(kind, func(t *testing.T) {
			// Not parallel: the subtests share nothing but are cheap.
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "hush.yaml")
			writeTestFile(t, cfgPath, fmt.Appendf(nil, `addr: "127.0.0.1:0"
database: {driver: sqlite, path: %q}
files: {enabled: false}
audit: {enabled: true, output: /dev/stdout, max_size_mb: 1, max_backups: 1}
metrics: {enabled: true}
auth: {require_for_create: false}
rate_limit: {enabled: false}
http: {shutdown_delay: 0s, shutdown_drain: 0s}
`, filepath.Join(dir, "hush.db")))

			child, collect := stdoutOf(t, kind, dir)
			h := runHush(t, bin, cfgPath, child)
			_ = child.Close() // the binary has its own copy
			checkSandbox(t, h.sandbox)
			body, err := json.Marshal(createSecret{Ciphertext: randEnvelope(64), ExpiresIn: 3600})
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequestWithContext(t.Context(), "POST", "http://"+h.addr+"/api/secrets", bytes.NewReader(body))
			req.Header.Set("X-Hush-Client", "1")
			req.Header.Set("Content-Type", "application/json")
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != 201 {
				t.Fatalf("create %d", res.StatusCode)
			}
			mreq, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+h.addr+"/metrics", nil)
			if mres, merr := http.DefaultClient.Do(mreq); merr != nil || mres.StatusCode != 200 {
				t.Fatalf("metrics %v", merr)
			} else {
				_ = mres.Body.Close()
			}
			h.stop(t)
			if !strings.Contains(h.log.String(), "audit=stdout") {
				t.Errorf("startup line does not say audit=stdout:\n%s", h.log.String())
			}
			if out := collect(); !bytes.Contains(out, []byte(`"secret.created"`)) {
				t.Errorf("stdout lacks the audit line: %q", out)
			}
		})
	}
}

// stdoutOf makes the binary's stdout of the given kind: the child's end,
// and a function returning everything written (call it after exit).
func stdoutOf(t *testing.T, kind, dir string) (*os.File, func() []byte) {
	t.Helper()
	var r, w *os.File
	switch kind {
	case "file":
		f, err := os.Create(filepath.Join(dir, "stdout")) //nolint:gosec // G304: test temp path
		if err != nil {
			t.Fatal(err)
		}
		return f, func() []byte {
			b, _ := os.ReadFile(f.Name())
			return b
		}
	case "pipe":
		var err error
		if r, w, err = os.Pipe(); err != nil {
			t.Fatal(err)
		}
	case "socket":
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		r, w = os.NewFile(uintptr(fds[0]), "stdout-r"), os.NewFile(uintptr(fds[1]), "stdout-w")
	}
	done := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(r) // until the binary exits
		_ = r.Close()
		done <- b
	}()
	return w, func() []byte {
		select {
		case b := <-done:
			return b
		case <-time.After(10 * time.Second):
			t.Fatal("stdout not closed")
			return nil
		}
	}
}

// buildHush builds the binary (the second build in a run is a link from
// the build cache).
func buildHush(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "hush")
	build := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-o", bin, ".") //nolint:gosec // fixed tool and package; bin is a test temp path
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// hushProc is a running binary.
type hushProc struct {
	cmd                        *exec.Cmd
	addr, metricsAddr, sandbox string
	log                        *syncBuffer
	lines                      chan string
}

// runHush starts the binary (stdout: the given file, else discarded) and
// waits for its startup line.
func runHush(t *testing.T, bin, cfgPath string, stdout *os.File) *hushProc {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, "-config", cfgPath) //nolint:gosec // the binary built by buildHush
	cmd.Env = append(os.Environ(), "HUSH_LOG_FORMAT=text")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = io.Discard
	if stdout != nil {
		cmd.Stdout = stdout
	}
	if serr := cmd.Start(); serr != nil {
		t.Fatal(serr)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	// Read the log until the startup line; keep collecting afterwards.
	h := &hushProc{cmd: cmd, log: &syncBuffer{}, lines: make(chan string, 64)}
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			_, _ = h.log.Write(append(sc.Bytes(), '\n'))
			select {
			case h.lines <- sc.Text():
			default:
			}
		}
		close(h.lines)
	}()
	kv := regexp.MustCompile(`(\w+)=("[^"]*"|\S+)`)
	deadline := time.After(30 * time.Second)
	for h.addr == "" {
		select {
		case l, ok := <-h.lines:
			if !ok {
				t.Fatalf("hush exited during startup:\n%s", h.log.String())
			}
			fields := map[string]string{}
			for _, m := range kv.FindAllStringSubmatch(l, -1) {
				fields[m[1]] = strings.Trim(m[2], `"`)
			}
			switch fields["msg"] {
			case "metrics listening":
				h.metricsAddr = fields["addr"]
			case "hush listening":
				h.addr, h.sandbox = fields["addr"], fields["sandbox"]
			}
		case <-deadline:
			t.Fatalf("no startup line:\n%s", h.log.String())
		}
	}
	return h
}

// stop sends SIGTERM and expects exit 0 and a log free of denials and
// errors.
func (h *hushProc) stop(t *testing.T) {
	t.Helper()
	if err := h.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for range h.lines { // until stderr closes (Wait must come after the last read)
	}
	if err := h.cmd.Wait(); err != nil {
		t.Errorf("exit: %v\n%s", err, h.log.String())
	}
	for _, bad := range []string{"permission denied", "operation not permitted", "level=ERROR"} {
		if strings.Contains(h.log.String(), bad) {
			t.Errorf("log contains %q:\n%s", bad, h.log.String())
		}
	}
}

// checkSandbox: on Linux seccomp is active (Landlock where the kernel has
// it); elsewhere the sandbox is off.
func checkSandbox(t *testing.T, sandbox string) {
	t.Helper()
	t.Logf("sandbox=%s", sandbox)
	if runtime.GOOS != "linux" {
		if sandbox != "off" {
			t.Errorf("sandbox=%q on %s, want off", sandbox, runtime.GOOS)
		}
		return
	}
	if !strings.Contains(sandbox, "seccomp") {
		t.Errorf("sandbox=%q: seccomp not active", sandbox)
	}
	if !strings.Contains(sandbox, "landlock:v") {
		t.Logf("Landlock not available on this kernel (sandbox=%s)", sandbox)
	}
}

// createSecret is the body of POST /api/secrets.
type createSecret struct {
	Ciphertext string `json:"ciphertext"`
	ExpiresIn  int    `json:"expiresIn"`
	HasFile    bool   `json:"hasFile,omitempty"`
	FileSize   int    `json:"fileSize,omitempty"`
}

func writeTestFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
