package store

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// Every backend scans all records of one kind (expired-but-unswept ones
// included, other kinds excluded) across pages, and stops on fn's error.
func TestScanKind(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	forEachSerial(t, func(t *testing.T, s Store) {
		ks, ok := s.(KindScanner)
		if !ok {
			t.Fatalf("%T does not implement KindScanner", s)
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
		*now = start.Add(90 * time.Minute) // half the secrets expired, not swept
		got := map[string]string{}
		err := ks.ScanKind(bg, KindSecret, func(r Record) error {
			if r.Kind != KindSecret || r.Owner != "o" || r.ExpiresAt.IsZero() {
				t.Fatalf("bad record %+v", r)
			}
			got[r.ID] = string(r.Data)
			return nil
		})
		if err != nil || len(got) != n {
			t.Fatalf("scanned %d of %d: %v", len(got), n, err)
		}
		for id, d := range want {
			if got[id] != d {
				t.Fatalf("%s: %q want %q", id, got[id], d)
			}
		}
		stop := errors.New("stop")
		calls := 0
		if err := ks.ScanKind(bg, KindSecret, func(Record) error { calls++; return stop }); !errors.Is(err, stop) || calls != 1 {
			t.Fatalf("stop: %v after %d calls", err, calls)
		}
		var metas []string
		if err := ks.ScanKind(bg, KindMeta, func(r Record) error { metas = append(metas, r.ID); return nil }); err != nil || len(metas) != 1 {
			t.Fatalf("meta scan %v %v", metas, err)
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
