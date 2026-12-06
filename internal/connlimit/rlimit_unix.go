//go:build unix

package connlimit

import "golang.org/x/sys/unix"

// ClampToFileLimit limits maxConns to what the process's RLIMIT_NOFILE soft
// limit can serve while keeping max(64, 10% of the limit) descriptors free
// for everything else. It first tries to raise the soft limit to the hard
// limit. It returns the (possibly lowered) cap and the soft limit in effect;
// the caller should warn when clamped != maxConns. On error maxConns is
// returned unchanged.
func ClampToFileLimit(maxConns int) (clamped int, limit uint64, err error) {
	return clampToFileLimit(maxConns, getNoFile, raiseNoFile)
}

func getNoFile() (soft, hard uint64, err error) {
	var r unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &r); err != nil {
		return 0, 0, err
	}
	return uint64(r.Cur), uint64(r.Max), nil //nolint:gosec,unconvert // int64 on some BSDs, never negative
}

func raiseNoFile() error {
	var r unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &r); err != nil {
		return err
	}
	r.Cur = r.Max
	return unix.Setrlimit(unix.RLIMIT_NOFILE, &r)
}
