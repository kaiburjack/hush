// Package store provides a small, atomic, expiring record store with
// SQLite, Redis and in-memory implementations. Business logic lives in the
// service layer; backends only move opaque bytes around.
package store

import (
	"context"
	"errors"
	"time"
)

// Kind namespaces records.
type Kind string

const (
	KindSecret  Kind = "secret"
	KindReceipt Kind = "receipt"
	KindRequest Kind = "request"
	// KindRevokedSession marks a logged-out session ID until the session
	// would have expired anyway.
	KindRevokedSession Kind = "session-revoked"
	// KindMailCap counts email-code mails per target address or per sender
	// over 24 hours (IDs are keyed HMACs, never addresses).
	KindMailCap Kind = "mail-cap"
	// KindQuota counts bytes per client or owner over a window (IDs are
	// keyed HMACs).
	KindQuota Kind = "quota"
	// KindMeta holds internal settings (e.g. the file-naming key). Meta
	// records never expire (ExpiresAt is Never), have no owner, and are
	// never returned by Sweep or ListByOwner.
	KindMeta Kind = "meta"
)

// MetaBlobNameKey is the KindMeta record holding the 32-byte key that
// stored file names are derived from (see blob.Namer).
const MetaBlobNameKey = "blob-name-key"

// Never is the expiry of records that must not expire (KindMeta).
var Never = time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
	// ErrOutcomeUnknown: the connection failed after a mutation was sent, so
	// it may or may not have been applied. It is never retried (a consume
	// could be applied twice).
	ErrOutcomeUnknown = errors.New("store: outcome unknown")
	// ErrStorageFull: the backend refused a write for lack of space
	// (e.g. Redis at maxmemory with noeviction).
	ErrStorageFull = errors.New("store: storage full")
)

// Record is an opaque stored item.
type Record struct {
	Kind      Kind
	ID        string
	Data      []byte
	ExpiresAt time.Time // records are invisible after this instant and returned by Sweep
	Owner     string    // optional secondary index (e.g. creator email)
}

// UpdateFunc receives the current record and returns the replacement.
// Returning (nil, nil) deletes the record. Returning an error aborts.
// The function may be called more than once (optimistic retries) and must
// be free of side effects.
type UpdateFunc func(cur Record) (*Record, error)

type Store interface {
	// Create inserts a record; ErrExists if the ID is taken (and not expired).
	Create(ctx context.Context, r Record) error
	// Get returns a live (unexpired) record or ErrNotFound.
	Get(ctx context.Context, kind Kind, id string) (Record, error)
	// Update atomically applies fn to a live record. ErrNotFound if missing.
	// Returns the stored result (zero Record if deleted).
	Update(ctx context.Context, kind Kind, id string, fn UpdateFunc) (Record, error)
	// Delete removes a record and returns it; ErrNotFound if missing.
	Delete(ctx context.Context, kind Kind, id string) (Record, error)
	// ListByOwner returns live records of a kind for an owner, newest expiry
	// first, at most ListLimit of them.
	ListByOwner(ctx context.Context, kind Kind, owner string) ([]Record, error)
	// Sweep atomically removes up to limit expired records and returns them,
	// so that each expired record is reported to exactly one caller.
	Sweep(ctx context.Context, now time.Time, limit int) ([]Record, error)
	Ping(ctx context.Context) error
	Close() error
}

// GetOrCreateMeta returns the data of the KindMeta record id, creating it
// with newData() if it does not exist yet. Race-safe across instances:
// when another one creates it first, its data is returned.
func GetOrCreateMeta(ctx context.Context, s Store, id string, newData func() ([]byte, error)) ([]byte, error) {
	rec, err := s.Get(ctx, KindMeta, id)
	if err == nil {
		return rec.Data, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	data, err := newData()
	if err != nil {
		return nil, err
	}
	err = s.Create(ctx, Record{Kind: KindMeta, ID: id, Data: data, ExpiresAt: Never})
	if errors.Is(err, ErrExists) {
		if rec, err = s.Get(ctx, KindMeta, id); err != nil {
			return nil, err
		}
		return rec.Data, nil
	}
	if err != nil {
		return nil, err
	}
	return data, nil
}

// OwnerCounter is implemented by stores that can count an owner's live
// records without reading them.
type OwnerCounter interface {
	CountByOwner(ctx context.Context, kind Kind, owner string) (int, error)
}

// KindScanner is implemented by stores that can visit every stored record
// of a kind, expired-but-unswept ones included, in no particular order (used
// by bounded maintenance passes such as re-deriving byte counters). fn
// returning an error stops the scan and ScanKind returns that error. Reads
// only; memory stays bounded (the scan is paged).
type KindScanner interface {
	ScanKind(ctx context.Context, kind Kind, fn func(Record) error) error
}

// ListLimit bounds ListByOwner results (callers show at most 500 and use
// the rest to report truncation).
const ListLimit = 1000

// redisOwnerScan bounds how many owner-index entries Redis reads per
// ListByOwner (the index is otherwise bounded by the per-owner live caps).
const redisOwnerScan = 5000

// clock is overridable in tests.
var Now = time.Now
