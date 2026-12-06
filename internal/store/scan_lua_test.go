package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// Every backend reads the reference record and scans all records of one
// kind (expired-but-unswept ones included, other kinds excluded), and stops
// on fn's error.
func TestScanSnapshot(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	forEachSerial(t, func(t *testing.T, s Store) {
		ss, ok := s.(SnapshotScanner)
		if !ok {
			t.Fatalf("%T does not implement SnapshotScanner", s)
		}
		start := time.Now()
		now := fakeClock(t, start)
		const n = 1100 // more than one page
		want := map[string]string{}
		for i := range n {
			id := "s:" + strconv.Itoa(i) // IDs may contain ':'
			mustCreate(t, s, Record{Kind: KindSecret, ID: id, Data: []byte(strconv.Itoa(i)), ExpiresAt: start.Add(time.Duration(i%2+1) * time.Hour), Owner: "o"})
			want[id] = strconv.Itoa(i)
		}
		mustCreate(t, s, Record{Kind: KindReceipt, ID: "s:0", Data: []byte("r"), ExpiresAt: start.Add(time.Hour)})
		mustCreate(t, s, Record{Kind: KindMeta, ID: "m", Data: []byte("k"), ExpiresAt: Never})
		mustCreate(t, s, Record{Kind: KindQuota, ID: "total", Data: []byte(`{"n":7}`), ExpiresAt: start.Add(2 * time.Hour), Owner: "q"})
		mustCreate(t, s, Record{Kind: KindQuota, ID: "old", Data: []byte(`{"n":1}`), ExpiresAt: start.Add(time.Hour)})
		*now = start.Add(90 * time.Minute) // half the secrets expired, not swept
		got := map[string]string{}
		ref, found, err := ss.ScanSnapshot(bg, KindQuota, "total", KindSecret, func(r Record) error {
			if r.Kind != KindSecret || r.Owner != "o" || r.ExpiresAt.IsZero() {
				t.Fatalf("bad record %+v", r)
			}
			if _, dup := got[r.ID]; dup {
				t.Fatalf("%s visited twice", r.ID)
			}
			got[r.ID] = string(r.Data)
			return nil
		})
		if err != nil || len(got) != n {
			t.Fatalf("scanned %d of %d: %v", len(got), n, err)
		}
		if !found || ref.Kind != KindQuota || ref.ID != "total" || string(ref.Data) != `{"n":7}` || ref.Owner != "q" ||
			ref.ExpiresAt.UnixMilli() != start.Add(2*time.Hour).UnixMilli() {
			t.Fatalf("reference %+v %v", ref, found)
		}
		for id, d := range want {
			if got[id] != d {
				t.Fatalf("%s: %q want %q", id, got[id], d)
			}
		}
		for _, id := range []string{"old", "missing"} { // expired, missing
			if ref, found, err := ss.ScanSnapshot(bg, KindQuota, id, KindReceipt, func(Record) error { return nil }); err != nil || found || ref.Data != nil {
				t.Fatalf("reference %s: %+v %v %v", id, ref, found, err)
			}
		}
		stop := errors.New("stop")
		calls := 0
		if _, _, err := ss.ScanSnapshot(bg, KindQuota, "total", KindSecret, func(Record) error { calls++; return stop }); !errors.Is(err, stop) || calls != 1 {
			t.Fatalf("stop: %v after %d calls", err, calls)
		}
		var metas []string
		if _, _, err := ss.ScanSnapshot(bg, KindQuota, "total", KindMeta, func(r Record) error { metas = append(metas, r.ID); return nil }); err != nil || len(metas) != 1 {
			t.Fatalf("meta scan %v %v", metas, err)
		}
		// A stopped scan leaves nothing running (Redis: the next one is not busy).
		seen := 0
		if _, _, err := ss.ScanSnapshot(bg, KindQuota, "total", KindSecret, func(Record) error { seen++; return nil }); err != nil || seen != n {
			t.Fatalf("after a stop: %d %v", seen, err)
		}
		cancelled, cancel := context.WithCancel(bg)
		cancel()
		if _, _, err := ss.ScanSnapshot(cancelled, KindQuota, "total", KindSecret, func(Record) error { return nil }); err == nil {
			t.Fatal("cancelled scan succeeded")
		}
	})
}

// A snapshot scan visits exactly the records that existed when it
// started, each once, whatever happens to them meanwhile: records deleted,
// swept, deleted by Update or replaced (an expired leftover) before the
// scan reached them are still visited, with their data then; records
// created during the scan, ahead of or behind its position, are not; and
// records deleted after the scan passed them are not visited again.
// Redis marks one record per page here, so every change lands between pages.
func TestScanSnapshotConcurrentChanges(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	forEachSerial(t, func(t *testing.T, s Store) {
		ss, ok := s.(SnapshotScanner)
		if !ok {
			t.Fatalf("%T does not implement SnapshotScanner", s)
		}
		r, isRedis := s.(*Redis)
		if isRedis {
			r.scanBatch = 1
		}
		start := time.Now()
		now := fakeClock(t, start)
		const n = 20
		want := map[string]string{}
		for i := range n {
			id := fmt.Sprintf("r%02d", i)
			mustCreate(t, s, Record{Kind: KindSecret, ID: id, Data: []byte(id), ExpiresAt: start.Add(time.Hour)})
			want[id] = id
		}
		for i, id := range []string{"swept", "x-leftover"} {
			mustCreate(t, s, Record{Kind: KindSecret, ID: id, Data: []byte(id), ExpiresAt: start.Add(time.Duration(i+1) * time.Minute)})
			want[id] = id
		}
		*now = start.Add(3 * time.Minute) // both expired, not swept
		got := map[string]string{}
		var visited []string
		created := 0
		fn := func(rec Record) error {
			if _, dup := got[rec.ID]; dup {
				t.Fatalf("%s visited twice", rec.ID)
			}
			got[rec.ID] = string(rec.Data)
			visited = append(visited, rec.ID)
			// Ahead of and behind the scan's position.
			created++
			mustCreate(t, s, Record{Kind: KindSecret, ID: fmt.Sprintf("new%02d", created), Data: []byte("new"), ExpiresAt: start.Add(time.Hour)})
			switch len(visited) {
			case 1:
				var ahead []string // not visited yet
				for i := range n {
					if id := fmt.Sprintf("r%02d", i); id != rec.ID {
						ahead = append(ahead, id)
					}
				}
				mustDelete(t, s, KindSecret, ahead[0])
				if _, err := s.Update(bg, KindSecret, ahead[1], func(Record) (*Record, error) { return nil, nil }); err != nil {
					t.Fatal(err)
				}
				if _, err := s.Update(bg, KindSecret, ahead[2], func(c Record) (*Record, error) { c.Data = []byte("updated"); return &c, nil }); err != nil {
					t.Fatal(err)
				}
				want[ahead[2]] = "?" // either version
				if sw, err := s.Sweep(bg, start.Add(90*time.Second), 10); err != nil || len(sw) != 1 || sw[0].ID != "swept" {
					t.Fatalf("sweep %+v %v", sw, err)
				}
				// A new record under a swept ID, and one replacing an
				// expired leftover.
				mustCreate(t, s, Record{Kind: KindSecret, ID: "swept", Data: []byte("recreated"), ExpiresAt: start.Add(time.Hour)})
				mustCreate(t, s, Record{Kind: KindSecret, ID: "x-leftover", Data: []byte("replaced"), ExpiresAt: start.Add(time.Hour)})
				if isRedis {
					if _, _, err := ss.ScanSnapshot(bg, KindQuota, "total", KindSecret, func(Record) error { return nil }); !errors.Is(err, ErrScanBusy) {
						t.Fatalf("second scan: %v", err)
					}
				}
			case n:
				mustDelete(t, s, KindSecret, visited[0]) // behind the position
			}
			return nil
		}
		if _, _, err := ss.ScanSnapshot(bg, KindQuota, "total", KindSecret, fn); err != nil {
			t.Fatal(err)
		}
		if len(got) != len(want) {
			t.Fatalf("visited %d records, want %d: %v", len(got), len(want), visited)
		}
		for id, d := range want {
			if g, ok := got[id]; !ok || (d != "?" && g != d) {
				t.Fatalf("%s: %q, want %q", id, g, d)
			}
		}
		if isRedis {
			for _, k := range []string{"active", "gone"} {
				if n, err := r.c.Exists(bg, r.scanKey(KindSecret, k)).Result(); err != nil || n != 0 {
					t.Fatalf("%s left behind: %d %v", k, n, err)
				}
			}
		}
	})
}

func TestGlobEscape(t *testing.T) {
	t.Parallel()

	if got := globEscape(`a*b?c[d]e\f`); got != `a\*b\?c\[d\]e\\f` {
		t.Fatal(got)
	}
}

// Lua create/consume keep the layout: replace an expired leftover, refuse
// a live one, expiry index, owner index, TTL of expiry plus grace.
func TestRedisLuaCreateDelete(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	mr := miniredis.RunT(t)
	r, err := OpenRedis("redis://"+mr.Addr(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r)
	start := time.Now()
	now := fakeClock(t, start)
	rec := Record{Kind: KindSecret, ID: "l1", Data: []byte("v1"), ExpiresAt: start.Add(time.Hour), Owner: "own"}
	mustCreate(t, r, rec)
	if err = r.Create(bg, rec); !errors.Is(err, ErrExists) {
		t.Fatalf("live duplicate: %v", err)
	}
	if ttl := mr.TTL("t:rec:secret:l1"); ttl < redisGrace || ttl > redisGrace+2*time.Hour {
		t.Fatalf("ttl %v", ttl)
	}
	if m, _ := mr.ZMembers("t:exp"); len(m) != 1 || m[0] != "secret:l1" {
		t.Fatalf("exp index %v", m)
	}
	if m, _ := mr.SMembers("t:own:secret:own"); len(m) != 1 || m[0] != "l1" {
		t.Fatalf("owner index %v", m)
	}
	// Expired but unswept: Delete doesn't take it, Create replaces it.
	*now = start.Add(2 * time.Hour)
	if _, err = r.Delete(bg, KindSecret, "l1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete expired: %v", err)
	}
	if !mr.Exists("t:rec:secret:l1") {
		t.Fatal("expired record removed by Delete (Sweep must report it)")
	}
	rec2 := Record{Kind: KindSecret, ID: "l1", Data: []byte("v2"), ExpiresAt: start.Add(3 * time.Hour), Owner: "own2"}
	mustCreate(t, r, rec2)
	got, err := r.Delete(bg, KindSecret, "l1")
	if err != nil || string(got.Data) != "v2" || got.Owner != "own2" || got.ExpiresAt.UnixMilli() != rec2.ExpiresAt.UnixMilli() || got.Kind != KindSecret || got.ID != "l1" {
		t.Fatalf("delete: %+v %v", got, err)
	}
	if mr.Exists("t:rec:secret:l1") {
		t.Fatal("record kept")
	}
	if m, _ := mr.SMembers("t:own:secret:own2"); len(m) != 0 {
		t.Fatalf("owner index kept %v", m)
	}
	if mr.Exists("t:exp") {
		if m, _ := mr.ZMembers("t:exp"); len(m) != 0 {
			t.Fatalf("exp index kept %v", m)
		}
	}
	if _, err := r.Delete(bg, KindSecret, "l1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	// Owner-less records leave no owner index.
	mustCreate(t, r, Record{Kind: KindSecret, ID: "l2", Data: []byte("x"), ExpiresAt: start.Add(3 * time.Hour)})
	for _, k := range mr.Keys() {
		if len(k) > 6 && k[:6] == "t:own:" {
			if m, _ := mr.SMembers(k); len(m) != 0 && k != "t:own:secret:own" {
				t.Fatalf("unexpected owner index %s %v", k, m)
			}
		}
	}
}

// A script whose reply is lost is not re-sent: the caller learns the
// outcome is unknown, and the write was applied at most once.
func TestRedisLuaOutcomeUnknown(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	direct, err := OpenRedis("redis://"+mr.Addr(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, direct)
	// Load both scripts, so EVALSHA (not the NOSCRIPT fallback) is what runs.
	mustCreate(t, direct, Record{Kind: KindSecret, ID: "warm", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)})
	mustDelete(t, direct, KindSecret, "warm")
	mustCreate(t, direct, Record{Kind: KindSecret, ID: "take", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)})

	// Checked once every (parallel) subtest has finished.
	t.Cleanup(func() {
		if _, err := direct.Get(bg, KindSecret, "new"); err != nil {
			t.Fatalf("create applied? %v", err)
		}
		if _, err := direct.Get(bg, KindSecret, "take"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("delete applied? %v", err)
		}
	})
	for name, op := range map[string]func(s *Redis) error{
		"create": func(s *Redis) error {
			return s.Create(bg, Record{Kind: KindSecret, ID: "new", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)})
		},
		"delete": func(s *Redis) error { _, err := s.Delete(bg, KindSecret, "take"); return err },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := newDropProxy(t, mr.Addr(), "EVALSHA", 1)
			r, err := OpenRedis(p.url(), "t:")
			if err != nil {
				t.Fatal(err)
			}
			closeOnCleanup(t, r)
			if err := op(r); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatalf("err = %v, want ErrOutcomeUnknown", err)
			}
			if p.triggers.Load() != 1 {
				t.Fatalf("EVALSHA sent %d times", p.triggers.Load())
			}
		})
	}
}

// Update probes liveness first: a miss (or an expired record) never WATCHes.
func TestRedisUpdateMissSkipsWatch(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	p := newDropProxy(t, mr.Addr(), "WATCH", 0) // count only
	r, err := OpenRedis(p.url(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r)
	keep := func(c Record) (*Record, error) { return &c, nil }
	if _, err := r.Update(bg, KindSecret, "missing", keep); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	mustCreate(t, r, Record{Kind: KindSecret, ID: "old", Data: []byte("x"), ExpiresAt: time.Now().Add(-time.Second)})
	if _, err := r.Update(bg, KindSecret, "old", keep); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if n := p.triggers.Load(); n != 0 {
		t.Fatalf("%d WATCH commands for misses", n)
	}
	mustCreate(t, r, Record{Kind: KindSecret, ID: "hit", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)})
	if _, err := r.Update(bg, KindSecret, "hit", keep); err != nil {
		t.Fatal(err)
	}
	if p.triggers.Load() == 0 {
		t.Fatal("hit did not use WATCH")
	}
}

// An instance that dies during a snapshot scan leaves its lease to run
// out. The data of records removed meanwhile (burned, swept, deleted by
// Update, replaced), ciphertext included, is handed to the scan in its gone
// list: that list expires with the lease instead of staying in Redis until
// the next scan of the kind starts.
func TestRedisGoneListExpiresWithLease(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	mr := miniredis.RunT(t)
	r, err := OpenRedis("redis://"+mr.Addr(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r)
	start := time.Now()
	now := fakeClock(t, start)
	for _, id := range []string{"burned", "updated", "swept", "leftover"} {
		exp := start.Add(time.Hour)
		if id == "swept" || id == "leftover" {
			exp = start.Add(time.Minute)
		}
		mustCreate(t, r, Record{Kind: KindSecret, ID: id, Data: []byte("CIPHERTEXT-" + id), ExpiresAt: exp})
	}
	// The crashed instance's scan: started, no page, never ended.
	keys := []string{r.scanKey(KindSecret, "epoch"), r.scanKey(KindSecret, "active"), r.scanKey(KindSecret, "gone"), r.recKey(KindQuota, "total-bytes")}
	if _, err := scanStartScript.Run(bg, r.c, keys, redisScanLease.Milliseconds()).Result(); err != nil {
		t.Fatal(err)
	}
	gone := "t:scan:secret:gone"
	checkTTL := func(step string) {
		t.Helper()
		if ttl, lease := mr.TTL(gone), mr.TTL("t:scan:secret:active"); ttl <= 0 || ttl < lease || ttl > lease+time.Second {
			t.Fatalf("%s: gone list TTL %v, lease %v", step, ttl, lease)
		}
	}
	mustDelete(t, r, KindSecret, "burned") // burn after reading
	checkTTL("delete")
	mr.FastForward(10 * time.Second) // the lease runs down
	if _, err := r.Update(bg, KindSecret, "updated", func(Record) (*Record, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	checkTTL("update to nil")
	*now = start.Add(2 * time.Minute)
	if sw, err := r.Sweep(bg, *now, 10); err != nil || len(sw) != 2 {
		t.Fatalf("sweep %+v %v", sw, err)
	}
	checkTTL("sweep")
	mustCreate(t, r, Record{Kind: KindSecret, ID: "leftover", Data: []byte("new"), ExpiresAt: start.Add(time.Hour)}) // replaces nothing now: swept
	if l, _ := mr.List(gone); len(l) != 4*4 {
		t.Fatalf("gone list has %d entries", len(l))
	}
	mr.FastForward(redisScanLease + time.Second)
	if mr.Exists("t:scan:secret:active") || mr.Exists(gone) {
		l, _ := mr.List(gone)
		t.Fatalf("after the lease: active %v, gone %q", mr.Exists("t:scan:secret:active"), l)
	}
	// A create replacing an expired leftover during a scan hands it over
	// with the same expiry.
	mustCreate(t, r, Record{Kind: KindSecret, ID: "old", Data: []byte("CIPHERTEXT-old"), ExpiresAt: start.Add(3 * time.Minute)})
	*now = start.Add(4 * time.Minute)
	if _, err := scanStartScript.Run(bg, r.c, keys, redisScanLease.Milliseconds()).Result(); err != nil {
		t.Fatal(err)
	}
	mustCreate(t, r, Record{Kind: KindSecret, ID: "old", Data: []byte("new"), ExpiresAt: start.Add(time.Hour)})
	checkTTL("create")
}

// A snapshot scan renews its lease after every SCAN step, also one that
// found no records of the scanned kind (a large keyspace mostly of other
// kinds), so a slow but progressing scan keeps it.
func TestRedisScanRenewsLeaseOnEmptySteps(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	r, err := OpenRedis("redis://"+mr.Addr(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r)
	mustCreate(t, r, Record{Kind: KindSecret, ID: "a", Data: []byte("a"), ExpiresAt: time.Now().Add(time.Hour)})
	const empty = 5 // steps without a match, each taking most of a lease
	r.scanKeys = func(ctx context.Context, cursor uint64, match string) ([]string, uint64, error) {
		mr.FastForward(redisScanLease - 10*time.Second)
		if cursor < empty {
			return nil, cursor + 1, nil
		}
		return r.c.Scan(ctx, 0, match, 1000).Result()
	}
	seen := 0
	if _, _, err := r.ScanSnapshot(bg, KindQuota, "total", KindSecret, func(Record) error { seen++; return nil }); err != nil || seen != 1 {
		t.Fatalf("scan: %d records, %v", seen, err)
	}
}
