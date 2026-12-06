package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strconv"
)

// bytesPerMB converts audit.max_size_mb into bytes (MiB).
const bytesPerMB int64 = 1 << 20

// rotatingFile is an append-only 0600 file that rotates itself
// (path -> path.1 -> ... -> path.<backups>) before a write would push it
// past max bytes. It is not safe for concurrent use: Logger.wmu serialises
// every Write and Close, so a line is always written whole into one file.
type rotatingFile struct {
	path    string
	f       *os.File
	size    int64 // bytes in the current file
	max     int64 // rotate threshold in bytes; 0 = never rotate
	limit   int64 // size at which the next rotation is attempted
	backups int   // rotated files to keep; 0 = truncate in place
}

func openFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // G304: path is the operator-configured audit output
	if err != nil {
		return nil, err
	}
	// The mode above applies only to a new file: tighten a pre-existing one
	// (e.g. created 0644 by an older version or by hand) too.
	if err := f.Chmod(0o600); err != nil {
		slog.Warn("audit log: could not restrict the file's permissions to 0600", "path", path, "err", err)
	}
	return f, nil
}

func openRotatingFile(path string, maxBytes int64, backups int) (*rotatingFile, error) {
	f, err := openFile(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		maxBytes = 0 // a pipe or device (e.g. /dev/null, a named FIFO): never rotated
	}
	r := &rotatingFile{path: path, f: f, size: st.Size(), max: max(maxBytes, 0), backups: max(backups, 0)}
	r.limit = r.max
	return r, nil
}

func (r *rotatingFile) Write(b []byte) (int, error) {
	// An empty file is never rotated, so a single over-long line still
	// gets written (into a file of its own) rather than dropped.
	if r.max > 0 && r.size > 0 && r.size+int64(len(b)) > r.limit {
		if err := r.rotate(); err != nil {
			// Keep the logger alive on the current file and only retry
			// once another max bytes have been written, not on every line.
			slog.Error("audit log rotation failed; still writing to the current file", "path", r.path, "err", err)
			r.limit = r.size + r.max
		} else {
			r.limit = r.max
		}
	}
	n, err := r.f.Write(b)
	r.size += int64(n)
	return n, err
}

func (r *rotatingFile) backup(i int) string { return r.path + "." + strconv.Itoa(i) }

func (r *rotatingFile) rotate() error {
	if r.backups == 0 {
		if err := r.f.Truncate(0); err != nil {
			return fmt.Errorf("truncate: %w", err)
		}
		r.size = 0
		return nil
	}
	// Drop the oldest backup, then shift the rest up by one.
	if err := os.Remove(r.backup(r.backups)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove oldest backup: %w", err)
	}
	for i := r.backups - 1; i >= 1; i-- {
		if err := os.Rename(r.backup(i), r.backup(i+1)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("shift backup: %w", err)
		}
	}
	// The open handle follows the rename, so a failure to reopen can be
	// undone and writing continues on the same file.
	if err := os.Rename(r.path, r.backup(1)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("rename current file: %w", err)
	}
	f, err := openFile(r.path)
	if err != nil {
		if undo := os.Rename(r.backup(1), r.path); undo != nil {
			err = errors.Join(err, undo)
		}
		return fmt.Errorf("reopen: %w", err)
	}
	if err := r.f.Close(); err != nil {
		slog.Error("audit log close after rotation", "path", r.backup(1), "err", err)
	}
	r.f, r.size = f, 0
	return nil
}

func (r *rotatingFile) Close() error { return r.f.Close() }
