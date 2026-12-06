//go:build unix

package blob

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// FreeBytes reports the space available to this process on the
// directory's file system (files.min_free_bytes).
func (d *Disk) FreeBytes() (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(d.dir, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil //nolint:gosec,unconvert // G115: block counts and sizes are non-negative
}

// syncDir fsyncs a directory, so that the renames in it survive a power
// loss.
func syncDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // G304: the configured files.dir
	if err != nil {
		return err
	}
	serr := f.Sync()
	return errors.Join(serr, f.Close())
}
