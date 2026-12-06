package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/HBTGmbH/hush/internal/events"
)

// event returns a sample event tagged with a fixed-width sequence number,
// so every line has the same length.
func event(i int) events.Event {
	e := sample()
	e.Details = map[string]any{"n": fmt.Sprintf("%05d", i)}
	return e
}

// lineLen is the byte length of one audit line written for event(i).
func lineLen(t *testing.T) int64 {
	t.Helper()
	var buf bytes.Buffer
	New(&buf, true).Handle(context.Background(), event(0))
	return int64(buf.Len())
}

func openTest(t *testing.T, path string, maxBytes int64, backups int) *Logger {
	t.Helper()
	l, err := openWithLimit(path, true, maxBytes, backups)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// readLines returns the sequence numbers in a file, failing on any line
// that is not complete, valid JSON.
func readLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		t.Fatalf("%s ends mid-line: %q", path, b)
	}
	var ns []string
	for _, line := range strings.SplitAfter(string(b), "\n") {
		if line == "" {
			continue
		}
		var m struct {
			Details struct {
				N string `json:"n"`
			} `json:"details"`
		}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%s: invalid line %q: %v", path, line, err)
		}
		ns = append(ns, m.Details.N)
	}
	return ns
}

func seq(from, to int) []string {
	var s []string
	for i := from; i < to; i++ {
		s = append(s, fmt.Sprintf("%05d", i))
	}
	return s
}

func eq(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestRotationAtThreshold(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "audit.ndjson")
	l := openTest(t, p, 3*lineLen(t), 5)
	for i := 0; i < 3; i++ { // exactly at the threshold: no rotation yet
		l.Handle(context.Background(), event(i))
	}
	if exists(p + ".1") {
		t.Fatal("rotated before exceeding max size")
	}
	l.Handle(context.Background(), event(3))
	if got := readLines(t, p+".1"); !eq(got, seq(0, 3)) {
		t.Fatalf("audit.ndjson.1 = %v", got)
	}
	if got := readLines(t, p); !eq(got, seq(3, 4)) {
		t.Fatalf("audit.ndjson = %v", got)
	}
	for _, f := range []string{p, p + ".1"} {
		if st, err := os.Stat(f); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: perms %v, err %v", f, st.Mode().Perm(), err)
		}
	}
}

func TestRotationShiftsAndCapsBackups(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "audit.ndjson")
	l := openTest(t, p, lineLen(t), 2) // one line per file
	for i := 0; i < 5; i++ {
		l.Handle(context.Background(), event(i))
	}
	for f, want := range map[string][]string{p: seq(4, 5), p + ".1": seq(3, 4), p + ".2": seq(2, 3)} {
		if got := readLines(t, f); !eq(got, want) {
			t.Errorf("%s = %v, want %v", filepath.Base(f), got, want)
		}
	}
	if exists(p + ".3") {
		t.Error("more backups than max_backups")
	}
}

func TestRotationNeverSplitsOrLosesLines(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "audit.ndjson")
	n := lineLen(t)
	maxBytes := 5*n/2 + 3 // not a multiple of the line length
	l := openTest(t, p, maxBytes, 100)
	for i := 0; i < 20; i++ {
		l.Handle(context.Background(), event(i))
	}
	var all []string
	for i := 100; i >= 1; i-- { // oldest backup first
		all = append(all, readLines(t, fmt.Sprintf("%s.%d", p, i))...)
	}
	all = append(all, readLines(t, p)...)
	if !eq(all, seq(0, 20)) {
		t.Fatalf("lines across files = %v", all)
	}
	if got := readLines(t, p+".1"); len(got) != 2 {
		t.Fatalf("expected 2 whole lines per file, got %v", got)
	}
}

func TestConcurrentWritersDuringRotation(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "audit.ndjson")
	maxBytes := 5 * lineLen(t)
	const writers, perWriter, backups = 8, 50, 1000
	l := openTest(t, p, maxBytes, backups)
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				l.Handle(context.Background(), event(w*perWriter+i))
			}
		}()
	}
	wg.Wait()
	seen := map[string]bool{}
	files := []string{p}
	for i := 1; i <= backups; i++ {
		files = append(files, fmt.Sprintf("%s.%d", p, i))
	}
	for _, f := range files {
		if st, err := os.Stat(f); err == nil && st.Size() > maxBytes {
			t.Errorf("%s is %d bytes > %d", filepath.Base(f), st.Size(), maxBytes)
		}
		for _, n := range readLines(t, f) {
			if seen[n] {
				t.Fatalf("duplicate line %s", n)
			}
			seen[n] = true
		}
	}
	if len(seen) != writers*perWriter {
		t.Fatalf("got %d lines, want %d", len(seen), writers*perWriter)
	}
}

func TestMaxBackupsZeroTruncates(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "audit.ndjson")
	l := openTest(t, p, 2*lineLen(t), 0)
	for i := 0; i < 5; i++ {
		l.Handle(context.Background(), event(i))
	}
	if got := readLines(t, p); !eq(got, seq(4, 5)) {
		t.Fatalf("audit.ndjson = %v", got)
	}
	if exists(p + ".1") {
		t.Fatal("backup kept with max_backups 0")
	}
}

func TestMaxSizeZeroNeverRotates(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "audit.ndjson")
	l, err := OpenRotating(p, true, 0, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	for i := 0; i < 200; i++ {
		l.Handle(context.Background(), event(i))
	}
	if got := readLines(t, p); !eq(got, seq(0, 200)) || exists(p+".1") {
		t.Fatalf("max_size_mb 0 rotated: %d lines in current file", len(got))
	}
}

func TestOpenRotatingUsesMiB(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "audit.ndjson")
	l, err := OpenRotating(p, true, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	rf, ok := l.w.(*rotatingFile)
	if !ok || rf.max != 3<<20 || rf.backups != 2 {
		t.Fatalf("writer = %#v", l.w)
	}
}

func TestStdStreamsIgnoreRotation(t *testing.T) {
	t.Parallel()

	for out, want := range map[string]*os.File{"stdout": os.Stdout, "stderr": os.Stderr} {
		l, err := OpenRotating(out, true, 1, 5)
		if err != nil {
			t.Fatal(err)
		}
		if l.w != want || l.c != nil {
			t.Errorf("%s: writer %#v", out, l.w)
		}
		if err := l.Close(); err != nil {
			t.Errorf("%s: close: %v", out, err)
		}
	}
}

func TestExistingFileSizeCounts(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "audit.ndjson")
	n := lineLen(t)
	pre := openTest(t, p, 0, 0)
	pre.Handle(context.Background(), event(0))
	pre.Handle(context.Background(), event(1))
	if err := pre.Close(); err != nil {
		t.Fatal(err)
	}
	l := openTest(t, p, 3*n, 5)
	l.Handle(context.Background(), event(2)) // 3 lines: at the threshold
	if exists(p + ".1") {
		t.Fatal("rotated too early")
	}
	l.Handle(context.Background(), event(3)) // would exceed: rotate
	if got := readLines(t, p+".1"); !eq(got, seq(0, 3)) {
		t.Fatalf("existing size ignored: audit.ndjson.1 = %v", got)
	}
}

func TestRotationFailureKeepsLogging(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	p := filepath.Join(dir, "audit.ndjson")
	// A non-empty directory where the backup must go makes rotation fail.
	if err := os.MkdirAll(filepath.Join(p+".1", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	l := openTest(t, p, lineLen(t), 1)
	for i := 0; i < 10; i++ {
		l.Handle(context.Background(), event(i))
	}
	if got := readLines(t, p); !eq(got, seq(0, 10)) {
		t.Fatalf("lines lost after failed rotation: %v", got)
	}
	// Once the obstacle is gone, rotation resumes.
	if err := os.RemoveAll(p + ".1"); err != nil {
		t.Fatal(err)
	}
	for i := 10; i < 30; i++ {
		l.Handle(context.Background(), event(i))
	}
	if got := readLines(t, p+".1"); len(got) == 0 {
		t.Fatal("rotation did not resume")
	}
}

func TestCloseClosesCurrentFileAfterRotation(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "audit.ndjson")
	l, err := openWithLimit(p, true, lineLen(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	l.Handle(context.Background(), event(0))
	l.Handle(context.Background(), event(1)) // rotates
	rf, ok := l.w.(*rotatingFile)
	if !ok {
		t.Fatalf("writer = %#v", l.w)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := rf.f.Write([]byte("x")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("current file still open after Close: %v", err)
	}
}

// review5 L5 (probe TestZZAuditPerms): a pre-existing audit file kept its
// loose mode (0644); opening it now tightens it to 0600.
func TestExistingAuditFileTightenedTo0600(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(p, nil, 0o644); err != nil { //nolint:gosec // G306: the loose mode is the point of the test
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil { //nolint:gosec // G302: the loose mode is the point of the test
		t.Fatal(err)
	}
	l, err := openWithLimit(p, false, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
}
