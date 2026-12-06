//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The real process: SIGTERM and SIGHUP stop a download like Ctrl-C (the
// temp file with decrypted data is removed, the one-time loss is explained)
// and exit 128+signal. Before, they killed the CLI and left the plaintext
// in .hush-*.part.
func TestSignalsRemovePartialDownloads(t *testing.T) {
	t.Parallel()

	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			t.Parallel()

			reached := make(chan struct{})
			h := newHarness(t, nil, stallAfter(stallBytes, func() { close(reached) }))
			link := h.mustSend("", nil, "--file", bigFile(t)) // one-time
			dir := t.TempDir()
			args, err := json.Marshal([]string{"open", link, "-o", filepath.Join(dir, "out.bin")})
			if err != nil {
				t.Fatal(err)
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestSignalHelperProcess$", "-test.count=1") //nolint:gosec // G204: this test binary itself, as a helper process
			cmd.Env = append(os.Environ(), "HUSH_CLI_SIGNAL_HELPER=1", "HUSH_CLI_HELPER_ARGS="+string(args), "HUSH_CLI_HELPER_HOME="+t.TempDir())
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-reached:
			case <-ctx.Done():
				_ = cmd.Process.Kill()
				t.Fatalf("the download never started: %s", stderr.String())
			}
			// Wait until decrypted data is on disk, then signal.
			for !hasData(t, dir) {
				if ctx.Err() != nil {
					_ = cmd.Process.Kill()
					t.Fatal("no decrypted data was written")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err = cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			err = cmd.Wait()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 128+int(sig) {
				t.Fatalf("exit: %v (want %d)\n%s", err, 128+int(sig), stderr.String())
			}
			if got := listDir(t, dir); len(got) != 0 {
				t.Fatalf("left behind: %v", got)
			}
			if !strings.Contains(stderr.String(), "interrupted during the download") || !strings.Contains(stderr.String(), "it is destroyed") {
				t.Fatalf("stderr: %s", stderr.String())
			}
		})
	}
}

func hasData(t *testing.T, dir string) bool {
	t.Helper()
	for _, p := range partFiles(t, dir) {
		if fi, err := os.Stat(p); err == nil && fi.Size() > 0 {
			return true
		}
	}
	return false
}

// TestSignalHelperProcess is the CLI process TestSignalsRemovePartialDownloads
// signals; it does nothing in a normal test run.
func TestSignalHelperProcess(t *testing.T) {
	t.Parallel()

	if os.Getenv("HUSH_CLI_SIGNAL_HELPER") != "1" {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv("HUSH_CLI_HELPER_ARGS")), &args); err != nil {
		os.Exit(99)
	}
	home := os.Getenv("HUSH_CLI_HELPER_HOME")
	os.Exit(runWithSignals(args, env{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr,
		getenv:  func(string) string { return "" },
		homeDir: func() (string, error) { return home, nil }}))
}
