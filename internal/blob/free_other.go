//go:build !unix

package blob

import "errors"

// FreeBytes is not supported on this platform.
func (d *Disk) FreeBytes() (uint64, error) { return 0, errors.ErrUnsupported }

// syncDir is a no-op: a directory cannot be fsynced on this platform.
func syncDir(string) error { return nil }
