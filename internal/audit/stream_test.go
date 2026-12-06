//go:build unix

package audit

import (
	"bufio"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// /dev/stdout and /dev/stderr are the standard streams, not files: opening
// /dev/stdout fails when stdout is a socket, and a file would be rotated.
func TestStream(t *testing.T) {
	t.Parallel()

	for out, want := range map[string]*os.File{
		"": os.Stdout, "stdout": os.Stdout, "/dev/stdout": os.Stdout,
		"stderr": os.Stderr, "/dev/stderr": os.Stderr,
		"/var/log/audit.ndjson": nil, "/dev/null": nil,
	} {
		if got := Stream(out); got != want {
			t.Errorf("Stream(%q) = %v, want %v", out, got, want)
		}
		if want == nil {
			continue
		}
		l, err := Open(out, false)
		if err != nil {
			t.Fatal(err)
		}
		if l.w != want || l.c != nil {
			t.Errorf("Open(%q) writes to %v (closer %v)", out, l.w, l.c)
		}
	}
}

// A pipe (here a named FIFO) is never rotated, whatever max_size_mb says:
// rotating would rename it.
func TestNoRotationForFIFO(t *testing.T) {
	t.Parallel()

	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: test path
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	l := openTest(t, fifo, 1, 1) // rotate after every byte, for a regular file
	for i := range 3 {
		l.Handle(t.Context(), event(i))
	}
	l.Flush()
	sc := bufio.NewScanner(r) // non-blocking: an empty FIFO fails instead of hanging
	for i := range 3 {
		if !sc.Scan() {
			t.Fatalf("line %d: %v", i, sc.Err())
		}
	}
	if _, err := os.Lstat(fifo + ".1"); err == nil {
		t.Error("the FIFO was rotated")
	}
	if st, err := os.Lstat(fifo); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		t.Errorf("the FIFO is gone: %v %v", st, err)
	}
}
