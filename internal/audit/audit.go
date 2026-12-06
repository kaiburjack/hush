// Package audit writes security-relevant events as NDJSON (one JSON object
// per line), suitable for shipping to a SIEM.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/HBTGmbH/hush/internal/events"
)

type Logger struct {
	mu    sync.Mutex
	w     io.Writer
	c     io.Closer
	logIP bool

	// Group commit (stdout/stderr): Handle appends to buf, and one write
	// per batch goes out at most flushDelay later (at once when buf is
	// large), so a burst of events costs one syscall instead of one each
	// and Handle never waits for the pipe. wmu orders the writes.
	buf     []byte
	pending bool
	wmu     sync.Mutex
	closed  bool
	// direct writes each line synchronously: files (rotation is decided
	// line by line, so batching could overshoot max_size_mb) and New.
	direct bool
}

// flushDelay bounds how long a line may wait in memory (lost on a crash);
// at flushBytes the caller writes synchronously (backpressure).
const (
	flushDelay = 2 * time.Millisecond
	flushBytes = 256 << 10
)

// Stream returns the standard stream output names ("stdout" or
// "/dev/stdout", "stderr" or "/dev/stderr"; "" is stdout), or nil for a
// file path. /dev/stdout is not opened as a file: it fails when stdout is a
// socket (journald) and could otherwise be "rotated".
func Stream(output string) *os.File {
	switch output {
	case "", "stdout", "/dev/stdout":
		return os.Stdout
	case "stderr", "/dev/stderr":
		return os.Stderr
	}
	return nil
}

// Open creates a logger writing to "stdout", "stderr" or an append-only
// file that is never rotated.
func Open(output string, logIP bool) (*Logger, error) {
	return OpenRotating(output, logIP, 0, 0)
}

// OpenRotating creates a logger writing to "stdout", "stderr" or an
// append-only 0600 file. A file is rotated (file -> file.1 -> ...
// file.<maxBackups>, oldest dropped) before a line would push it past
// maxSizeMB MiB; maxSizeMB 0 never rotates and maxBackups 0 truncates the
// file in place instead of keeping backups. Rotation is ignored for the
// standard streams.
func OpenRotating(output string, logIP bool, maxSizeMB, maxBackups int) (*Logger, error) {
	return openWithLimit(output, logIP, int64(maxSizeMB)*bytesPerMB, maxBackups)
}

// openWithLimit is OpenRotating with the threshold in bytes (for tests).
func openWithLimit(output string, logIP bool, maxBytes int64, maxBackups int) (*Logger, error) {
	l := &Logger{logIP: logIP}
	if s := Stream(output); s != nil {
		l.w = s
	} else {
		f, err := openRotatingFile(output, maxBytes, maxBackups)
		if err != nil {
			return nil, fmt.Errorf("open audit log: %w", err)
		}
		l.w, l.c = f, f
		l.direct = true
	}
	return l, nil
}

// New wraps an arbitrary writer (used in tests); lines are written
// synchronously.
func New(w io.Writer, logIP bool) *Logger { return &Logger{w: w, logIP: logIP, direct: true} }

// SchemaVersion is the audit line format version, written as "v" in every
// line (docs/DESIGN.md §5 describes the schema). It changes only when a
// field is renamed or removed or its meaning changes; new fields and event
// types may appear without a bump.
const SchemaVersion = 1

// line is one audit line: the schema version, then the event.
type line struct {
	V int `json:"v"`
	events.Event
}

func (l *Logger) Handle(_ context.Context, e events.Event) {
	e = e.Sanitize() // no raw IDs, bounded field sizes (the Bus does this too)
	if !l.logIP {
		e.IP = ""
	}
	b, err := json.Marshal(line{V: SchemaVersion, Event: e})
	if err != nil {
		slog.Error("audit marshal", "err", err)
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	if l.closed || l.direct {
		l.mu.Unlock()
		l.wmu.Lock()
		l.write(b)
		l.wmu.Unlock()
		return
	}
	l.buf = append(l.buf, b...)
	switch {
	case len(l.buf) >= flushBytes:
		l.mu.Unlock()
		l.Flush()
	case !l.pending:
		l.pending = true
		l.mu.Unlock()
		time.AfterFunc(flushDelay, l.Flush)
	default:
		l.mu.Unlock()
	}
}

// Flush writes the buffered lines now (one write).
func (l *Logger) Flush() {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	l.mu.Lock()
	b := l.buf
	l.buf, l.pending = nil, false
	l.mu.Unlock()
	if len(b) > 0 {
		l.write(b)
	}
}

// write writes whole lines; the caller holds wmu.
func (l *Logger) write(b []byte) {
	if _, err := l.w.Write(b); err != nil {
		slog.Error("audit write failed", "err", err)
	}
}

// Close flushes buffered lines and closes a file output. Events after
// Close are written synchronously.
func (l *Logger) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.Flush()
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.c != nil {
		return l.c.Close()
	}
	return nil
}
