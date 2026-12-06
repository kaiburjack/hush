package config

import "time"

// BlobGrace is how long after its stored expiry the file sweep deletes a
// leftover file (and how old an abandoned upload must be).
const BlobGrace = time.Hour

// LifecycleDays is the object age, in whole days, after which an S3
// lifecycle rule may delete Hush's files without touching a live one: a
// file is stored after its secret was created, so it is never older than
// limits.max_expiry while its secret lives; plus the sweep's grace,
// rounded up (lifecycle rules count whole days).
func LifecycleDays(maxExpiry time.Duration) int {
	const day = 24 * time.Hour
	return int((maxExpiry + BlobGrace + day - 1) / day)
}
