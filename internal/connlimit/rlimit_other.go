//go:build !unix

package connlimit

// ClampToFileLimit returns maxConns unchanged: this platform has no
// RLIMIT_NOFILE.
func ClampToFileLimit(maxConns int) (clamped int, limit uint64, err error) {
	return maxConns, 0, nil
}
