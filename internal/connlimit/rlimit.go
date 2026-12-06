package connlimit

import "math"

// minHeadroom is the least number of file descriptors ClampToFileLimit keeps
// free for the database, files, S3/SMTP/webhook sockets and listeners.
const minHeadroom = 64

// clampToFileLimit is ClampToFileLimit with the rlimit calls injected.
// getLimit returns the soft and hard RLIMIT_NOFILE; raise (may be nil) tries
// to lift the soft limit to the hard one.
func clampToFileLimit(maxConns int, getLimit func() (soft, hard uint64, err error), raise func() error) (int, uint64, error) {
	soft, hard, err := getLimit()
	if err != nil {
		return maxConns, 0, err
	}
	if soft < hard && raise != nil && raise() == nil {
		if s, _, err := getLimit(); err == nil {
			soft = s
		}
	}
	return clampTo(maxConns, soft), soft, nil
}

// clampTo returns maxConns limited to what a soft file limit allows after
// reserving headroom: max(64, 10% of soft). With a tiny limit half of it is
// used, and at least one connection is always allowed. maxConns <= 0 (no
// cap) is turned into that bound unless the limit is effectively unlimited.
func clampTo(maxConns int, soft uint64) int {
	headroom := max(uint64(minHeadroom), soft/10)
	avail := soft / 2
	if soft > headroom {
		avail = soft - headroom
	}
	avail = max(avail, 1)
	if avail > math.MaxInt32 {
		// RLIM_INFINITY or close to it: nothing to clamp.
		return maxConns
	}
	a := int(avail) //nolint:gosec // bounded by math.MaxInt32 above
	if maxConns <= 0 || maxConns > a {
		return a
	}
	return maxConns
}
