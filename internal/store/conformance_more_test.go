package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"
)

// fakeClock pins store.Now for one test.
func fakeClock(t *testing.T, start time.Time) *time.Time {
	now := start
	Now = func() time.Time { return now }
	t.Cleanup(func() { Now = time.Now })
	return &now
}

// forEach runs fn on every backend, the backends in parallel.
func forEach(t *testing.T, fn func(t *testing.T, s Store)) {
	t.Helper()
	for name, mk := range backends() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fn(t, mk(t))
		})
	}
}

// forEachSerial runs fn on every backend, one after the other: for tests
// that pin the global Now clock (fakeClock).
func forEachSerial(t *testing.T, fn func(t *testing.T, s Store)) {
	t.Helper()
	for name, mk := range backends() {
		t.Run(name, func(t *testing.T) { fn(t, mk(t)) })
	}
}

var bg = context.Background()

// mustCreate creates r, failing the test on error.
func mustCreate(t *testing.T, s Store, r Record) {
	t.Helper()
	if err := s.Create(bg, r); err != nil {
		t.Fatal(err)
	}
}

// mustDelete deletes an existing record, failing the test on error.
func mustDelete(t *testing.T, s Store, kind Kind, id string) {
	t.Helper()
	if _, err := s.Delete(bg, kind, id); err != nil {
		t.Fatal(err)
	}
}

func TestExpiryBoundary(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	forEachSerial(t, func(t *testing.T, s Store) {
		base := time.Now().Truncate(time.Second)
		now := fakeClock(t, base)
		exp := base.Add(time.Minute)
		mustCreate(t, s, Record{Kind: KindSecret, ID: "edge", Data: []byte("x"), ExpiresAt: exp, Owner: "o"})

		*now = exp.Add(-time.Millisecond)
		if _, err := s.Get(bg, KindSecret, "edge"); err != nil {
			t.Fatalf("1ms before expiry: %v", err)
		}
		if l, _ := s.ListByOwner(bg, KindSecret, "o"); len(l) != 1 {
			t.Fatal("listed before expiry")
		}
		if swept, _ := s.Sweep(bg, *now, 10); len(swept) != 0 {
			t.Fatalf("swept a live record: %+v", swept)
		}

		*now = exp
		if _, err := s.Get(bg, KindSecret, "edge"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("at the expiry instant: %v", err)
		}
		if _, err := s.Update(bg, KindSecret, "edge", func(c Record) (*Record, error) { return &c, nil }); !errors.Is(err, ErrNotFound) {
			t.Fatalf("update of expired record: %v", err)
		}
		if _, err := s.Delete(bg, KindSecret, "edge"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("delete (take) of expired record must fail: %v", err)
		}
		if l, _ := s.ListByOwner(bg, KindSecret, "o"); len(l) != 0 {
			t.Fatal("expired record listed")
		}
	})
}

func TestRecreateBeforeSweep(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	forEachSerial(t, func(t *testing.T, s Store) {
		base := time.Now()
		now := fakeClock(t, base)
		mustCreate(t, s, Record{Kind: KindSecret, ID: "r", Data: []byte("old"), ExpiresAt: base.Add(time.Minute)})
		*now = base.Add(2 * time.Minute)
		if err := s.Create(bg, Record{Kind: KindSecret, ID: "r", Data: []byte("new"), ExpiresAt: base.Add(time.Hour)}); err != nil {
			t.Fatalf("create over an expired record: %v", err)
		}
		swept, _ := s.Sweep(bg, *now, 10)
		for _, r := range swept {
			if r.ID == "r" {
				t.Fatalf("sweep removed the live replacement: %+v", r)
			}
		}
		if got, err := s.Get(bg, KindSecret, "r"); err != nil || string(got.Data) != "new" {
			t.Fatalf("replacement: %q %v", got.Data, err)
		}
	})
}

func TestUpdateMovesOwnerAndExpiry(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	forEachSerial(t, func(t *testing.T, s Store) {
		base := time.Now()
		now := fakeClock(t, base)
		mustCreate(t, s, Record{Kind: KindRequest, ID: "m", Data: []byte("x"), ExpiresAt: base.Add(time.Minute), Owner: "alice"})
		_, err := s.Update(bg, KindRequest, "m", func(c Record) (*Record, error) {
			c.Owner, c.ExpiresAt = "bob", base.Add(time.Hour)
			return &c, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if l, _ := s.ListByOwner(bg, KindRequest, "alice"); len(l) != 0 {
			t.Fatalf("old owner still indexed: %+v", l)
		}
		if l, _ := s.ListByOwner(bg, KindRequest, "bob"); len(l) != 1 {
			t.Fatalf("new owner not indexed: %+v", l)
		}
		*now = base.Add(30 * time.Minute) // past the old expiry, before the new one
		if _, err := s.Get(bg, KindRequest, "m"); err != nil {
			t.Fatalf("extended expiry not applied: %v", err)
		}
		if swept, _ := s.Sweep(bg, *now, 10); len(swept) != 0 {
			t.Fatalf("swept with stale expiry: %+v", swept)
		}
	})
}

func TestListByOwnerIsolation(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	forEachSerial(t, func(t *testing.T, s Store) {
		base := time.Now()
		fakeClock(t, base)
		mk := func(kind Kind, id, owner string, ttl time.Duration) {
			if err := s.Create(bg, Record{Kind: kind, ID: id, Data: []byte(id), ExpiresAt: base.Add(ttl), Owner: owner}); err != nil {
				t.Fatal(err)
			}
		}
		mk(KindReceipt, "r1", "u1", time.Hour)
		mk(KindReceipt, "r2", "u1", 3*time.Hour)
		mk(KindReceipt, "r3", "u1", 2*time.Hour)
		mk(KindRequest, "q1", "u1", time.Hour) // other kind
		mk(KindReceipt, "r4", "u2", time.Hour) // other owner
		mk(KindReceipt, "r5", "", time.Hour)   // anonymous
		l, err := s.ListByOwner(bg, KindReceipt, "u1")
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, r := range l {
			ids = append(ids, r.ID)
		}
		if fmt.Sprint(ids) != "[r2 r3 r1]" {
			t.Fatalf("order/isolation: %v", ids)
		}
		if l, _ := s.ListByOwner(bg, KindReceipt, ""); len(l) != 0 {
			t.Fatalf("empty owner must list nothing: %+v", l)
		}
		if l, _ := s.ListByOwner(bg, KindReceipt, "nobody"); len(l) != 0 {
			t.Fatal("unknown owner listed records")
		}
		// Deleting removes from the index.
		mustDelete(t, s, KindReceipt, "r2")
		if l, _ := s.ListByOwner(bg, KindReceipt, "u1"); len(l) != 2 {
			t.Fatalf("after delete: %d", len(l))
		}
	})
}

func TestSweepBatches(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	forEachSerial(t, func(t *testing.T, s Store) {
		base := time.Now()
		now := fakeClock(t, base)
		for i := range 7 {
			mustCreate(t, s, Record{Kind: KindSecret, ID: "e" + strconv.Itoa(i), Data: []byte("x"), ExpiresAt: base.Add(time.Minute), Owner: "o"})
		}
		mustCreate(t, s, Record{Kind: KindSecret, ID: "live", Data: []byte("x"), ExpiresAt: base.Add(time.Hour)})
		*now = base.Add(2 * time.Minute)
		seen := map[string]bool{}
		var sizes []int
		for range 5 {
			got, err := s.Sweep(bg, *now, 3)
			if err != nil {
				t.Fatal(err)
			}
			sizes = append(sizes, len(got))
			for _, r := range got {
				if seen[r.ID] {
					t.Fatalf("%s swept twice", r.ID)
				}
				seen[r.ID] = true
			}
		}
		if fmt.Sprint(sizes) != "[3 3 1 0 0]" || len(seen) != 7 || seen["live"] {
			t.Fatalf("sizes %v seen %v", sizes, seen)
		}
		if l, _ := s.ListByOwner(bg, KindSecret, "o"); len(l) != 0 {
			t.Fatal("swept records still indexed")
		}
		if _, err := s.Get(bg, KindSecret, "live"); err != nil {
			t.Fatal("live record swept")
		}
	})
}

func TestConcurrentSweepReportsOnce(t *testing.T) {
	t.Parallel()

	forEach(t, func(t *testing.T, s Store) {
		base := time.Now()
		for i := range 40 {
			mustCreate(t, s, Record{Kind: KindRequest, ID: "c" + strconv.Itoa(i), Data: []byte("x"), ExpiresAt: base.Add(time.Minute)})
		}
		later := base.Add(time.Hour)
		var mu sync.Mutex
		count := map[string]int{}
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					got, err := s.Sweep(bg, later, 5)
					if err != nil {
						t.Error(err)
						return
					}
					mu.Lock()
					for _, r := range got {
						count[r.ID]++
					}
					mu.Unlock()
					if len(got) == 0 {
						return
					}
				}
			}()
		}
		wg.Wait()
		if len(count) != 40 {
			t.Fatalf("swept %d of 40", len(count))
		}
		for id, n := range count {
			if n != 1 {
				t.Fatalf("%s reported %d times", id, n)
			}
		}
	})
}

func TestConcurrentUpdatesAreSerialised(t *testing.T) {
	t.Parallel()

	forEach(t, func(t *testing.T, s Store) {
		mustCreate(t, s, Record{Kind: KindSecret, ID: "ctr", Data: []byte("0"), ExpiresAt: time.Now().Add(time.Hour)})
		var wg sync.WaitGroup
		const n = 40
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := s.Update(bg, KindSecret, "ctr", func(c Record) (*Record, error) {
					v, _ := strconv.Atoi(string(c.Data))
					c.Data = []byte(strconv.Itoa(v + 1))
					return &c, nil
				})
				if err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		got, _ := s.Get(bg, KindSecret, "ctr")
		if string(got.Data) != strconv.Itoa(n) {
			t.Fatalf("lost updates: %s", got.Data)
		}
	})
}

func TestUpdateVsDeleteRace(t *testing.T) {
	t.Parallel()

	// A record deleted concurrently with updates is never resurrected.
	forEach(t, func(t *testing.T, s Store) {
		for i := range 10 {
			id := "u" + strconv.Itoa(i)
			mustCreate(t, s, Record{Kind: KindSecret, ID: id, Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)})
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, err := s.Update(bg, KindSecret, id, func(c Record) (*Record, error) { c.Data = append(c.Data, 'y'); return &c, nil })
					if err != nil && !errors.Is(err, ErrNotFound) { // losing to the delete is fine
						t.Error(err)
					}
				}()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.Delete(bg, KindSecret, id); err != nil {
					t.Error(err)
				}
			}()
			wg.Wait()
			if _, err := s.Get(bg, KindSecret, id); !errors.Is(err, ErrNotFound) {
				t.Fatalf("%s resurrected after delete", id)
			}
		}
	})
}

func TestBinaryDataAndRevocationKind(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	forEachSerial(t, func(t *testing.T, s Store) {
		bin := []byte{0, 1, 2, 0xff, 0xfe, '\n', '"', '\'', 0}
		big := bytes.Repeat([]byte{0xAB, 0x00}, 600<<10) // 1.2 MB
		mustCreate(t, s, Record{Kind: KindSecret, ID: "bin", Data: bin, ExpiresAt: time.Now().Add(time.Hour)})
		mustCreate(t, s, Record{Kind: KindSecret, ID: "big", Data: big, ExpiresAt: time.Now().Add(time.Hour)})
		if g, _ := s.Get(bg, KindSecret, "bin"); !bytes.Equal(g.Data, bin) {
			t.Fatalf("binary data mangled: %v", g.Data)
		}
		if g, _ := s.Get(bg, KindSecret, "big"); !bytes.Equal(g.Data, big) {
			t.Fatal("large data mangled")
		}

		base := time.Now()
		now := fakeClock(t, base)
		if err := s.Create(bg, Record{Kind: KindRevokedSession, ID: "sid-1", Data: []byte("{}"), ExpiresAt: base.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := s.Create(bg, Record{Kind: KindRevokedSession, ID: "sid-1", Data: []byte("{}"), ExpiresAt: base.Add(time.Hour)}); !errors.Is(err, ErrExists) {
			t.Fatalf("duplicate revocation: %v", err)
		}
		if _, err := s.Get(bg, KindSecret, "sid-1"); !errors.Is(err, ErrNotFound) {
			t.Fatal("revocations leak into other kinds")
		}
		*now = base.Add(2 * time.Hour)
		swept, _ := s.Sweep(bg, *now, 100)
		found := false
		for _, r := range swept {
			if r.Kind == KindRevokedSession && r.ID == "sid-1" {
				found = true
			}
		}
		if !found {
			t.Fatalf("revocation not swept: %+v", swept)
		}
	})
}

func TestSameIDAcrossKinds(t *testing.T) {
	t.Parallel()

	forEach(t, func(t *testing.T, s Store) {
		exp := time.Now().Add(time.Hour)
		for _, k := range []Kind{KindSecret, KindReceipt, KindRequest, KindRevokedSession} {
			if err := s.Create(bg, Record{Kind: k, ID: "same", Data: []byte(k), ExpiresAt: exp}); err != nil {
				t.Fatalf("%s: %v", k, err)
			}
		}
		mustDelete(t, s, KindReceipt, "same")
		for _, k := range []Kind{KindSecret, KindRequest, KindRevokedSession} {
			if g, err := s.Get(bg, k, "same"); err != nil || string(g.Data) != string(k) {
				t.Fatalf("%s: %q %v", k, g.Data, err)
			}
		}
	})
}

func TestPingAndClose(t *testing.T) {
	t.Parallel()

	forEach(t, func(t *testing.T, s Store) {
		if err := s.Ping(bg); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestUpdateFuncErrorIsNotRetriedForever(t *testing.T) {
	t.Parallel()

	forEach(t, func(t *testing.T, s Store) {
		mustCreate(t, s, Record{Kind: KindSecret, ID: "e1", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)})
		calls := 0
		_, err := s.Update(bg, KindSecret, "e1", func(Record) (*Record, error) { calls++; return nil, ErrNotFound })
		if !errors.Is(err, ErrNotFound) || calls != 1 {
			t.Fatalf("err=%v calls=%d", err, calls)
		}
	})
}

// L7: ListByOwner returns at most ListLimit records, newest first.
func TestListByOwnerIsBounded(t *testing.T) {
	t.Parallel()

	m := NewMemory()
	ctx := context.Background()
	now := time.Now()
	for i := range ListLimit + 20 {
		if err := m.Create(ctx, Record{Kind: KindReceipt, ID: strconv.Itoa(i), Data: []byte("x"), ExpiresAt: now.Add(time.Hour + time.Duration(i)*time.Second), Owner: "o"}); err != nil {
			t.Fatal(err)
		}
	}
	recs, err := m.ListByOwner(ctx, KindReceipt, "o")
	if err != nil || len(recs) != ListLimit || recs[0].ID != strconv.Itoa(ListLimit+19) {
		t.Fatalf("%d records, first %v, err %v", len(recs), recs[0].ID, err)
	}
}
