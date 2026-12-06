package store

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// Meta records never expire and are invisible to Sweep and ListByOwner.
func TestMetaNeverExpiresOrSweeps(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	forEachSerial(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		calls := 0
		mk := func() ([]byte, error) { calls++; return []byte(fmt.Sprintf("key-%d", calls)), nil }
		first, err := GetOrCreateMeta(ctx, s, MetaBlobNameKey, mk)
		if err != nil || string(first) != "key-1" {
			t.Fatalf("create: %q %v", first, err)
		}
		// Far in the future, nothing sweeps it and it is still the same key.
		now := fakeClock(t, time.Now().AddDate(500, 0, 0))
		if recs, serr := s.Sweep(ctx, *now, 1000); serr != nil || len(recs) != 0 {
			t.Fatalf("sweep returned %d records (%v)", len(recs), serr)
		}
		if recs, lerr := s.ListByOwner(ctx, KindMeta, ""); lerr != nil || len(recs) != 0 {
			t.Fatalf("listed %v %v", recs, lerr)
		}
		again, err := GetOrCreateMeta(ctx, s, MetaBlobNameKey, mk)
		if err != nil || string(again) != "key-1" || calls != 1 {
			t.Fatalf("second call: %q %v (newData called %d times)", again, err, calls)
		}
	})
}

// Two instances on one Redis share the key; it has no TTL, stays out of
// the expiry index, and lives under the configured prefix (ACL ~hush:*).
func TestMetaRedisLayout(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	ctx := context.Background()
	a, err := OpenRedis("redis://"+mr.Addr(), "hush:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, a)
	key, err := GetOrCreateMeta(ctx, a, MetaBlobNameKey, func() ([]byte, error) { return []byte("k1"), nil })
	if err != nil {
		t.Fatal(err)
	}
	k := "hush:rec:meta:" + MetaBlobNameKey
	if !mr.Exists(k) || mr.TTL(k) != 0 {
		t.Fatalf("key %s exists=%v ttl=%v", k, mr.Exists(k), mr.TTL(k))
	}
	if mr.Exists("hush:exp") {
		if members, _ := mr.ZMembers("hush:exp"); len(members) != 0 {
			t.Fatalf("meta record in the expiry index: %v", members)
		}
	}
	for _, other := range mr.Keys() {
		if len(other) < 5 || other[:5] != "hush:" {
			t.Fatalf("key outside the prefix: %s", other)
		}
	}
	b, err := OpenRedis("redis://"+mr.Addr(), "hush:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, b)
	got, err := GetOrCreateMeta(ctx, b, MetaBlobNameKey, func() ([]byte, error) { return []byte("k2"), nil })
	if err != nil || string(got) != string(key) {
		t.Fatalf("second instance got %q %v", got, err)
	}
}

// Concurrent get-or-create, from several store instances on one database,
// yields a single key.
func TestGetOrCreateMetaConcurrent(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	dbPath := filepath.Join(t.TempDir(), "meta.db")
	mem := NewMemory()
	instances := map[string]func(t *testing.T) Store{
		"memory": func(*testing.T) Store { return mem },
		"sqlite": func(t *testing.T) Store {
			s, err := OpenSQLite(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			closeOnCleanup(t, s)
			return s
		},
		"redis": func(t *testing.T) Store {
			s, err := OpenRedis("redis://"+mr.Addr(), "c:")
			if err != nil {
				t.Fatal(err)
			}
			closeOnCleanup(t, s)
			return s
		},
	}
	for name, open := range instances {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			const n = 16
			stores := make([]Store, 4)
			for i := range stores {
				stores[i] = open(t)
			}
			keys := make([]string, n)
			errs := make([]error, n)
			var wg sync.WaitGroup
			for i := range n {
				wg.Go(func() {
					k, err := GetOrCreateMeta(context.Background(), stores[i%len(stores)], MetaBlobNameKey,
						func() ([]byte, error) { return []byte(fmt.Sprintf("candidate-%d", i)), nil })
					keys[i], errs[i] = string(k), err
				})
			}
			wg.Wait()
			for i := range n {
				if errs[i] != nil {
					t.Fatalf("caller %d: %v", i, errs[i])
				}
				if keys[i] != keys[0] {
					t.Fatalf("callers got different keys: %q vs %q", keys[i], keys[0])
				}
			}
		})
	}
}
