package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// backends returns a constructor per store backend; each takes the
// (sub)test that owns the store.
func backends() map[string]func(t *testing.T) Store {
	return map[string]func(t *testing.T) Store{
		"memory": func(*testing.T) Store { return NewMemory() },
		"sqlite": func(t *testing.T) Store {
			s, err := OpenSQLite(filepath.Join(t.TempDir(), "t.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() }) // best effort: TestPingAndClose closes it itself
			return s
		},
		"redis": func(t *testing.T) Store {
			mr := miniredis.RunT(t)
			s, err := OpenRedis("redis://"+mr.Addr(), "t:")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() }) // best effort: TestPingAndClose closes it itself
			return s
		},
	}
}

func TestConformance(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	for name, mk := range backends() {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			base := time.Now()
			now := base
			Now = func() time.Time { return now }
			t.Cleanup(func() { Now = time.Now })

			s := mk(t)
			rec := Record{Kind: KindSecret, ID: "a", Data: []byte("hello"), ExpiresAt: base.Add(time.Hour), Owner: "u@x"}
			if err := s.Create(ctx, rec); err != nil {
				t.Fatal(err)
			}
			if err := s.Create(ctx, rec); !errors.Is(err, ErrExists) {
				t.Fatalf("duplicate create: %v", err)
			}
			got, err := s.Get(ctx, KindSecret, "a")
			if err != nil || string(got.Data) != "hello" || got.Owner != "u@x" {
				t.Fatalf("get: %+v %v", got, err)
			}
			if got.ExpiresAt.UnixMilli() != rec.ExpiresAt.UnixMilli() {
				t.Fatalf("expiry mismatch %v vs %v", got.ExpiresAt, rec.ExpiresAt)
			}
			if _, err = s.Get(ctx, KindReceipt, "a"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("kinds must be separate: %v", err)
			}

			// Update
			up, err := s.Update(ctx, KindSecret, "a", func(cur Record) (*Record, error) {
				cur.Data = append(cur.Data, '!')
				return &cur, nil
			})
			if err != nil || string(up.Data) != "hello!" {
				t.Fatalf("update: %q %v", up.Data, err)
			}
			// Aborted update leaves data intact.
			boom := errors.New("boom")
			if _, err = s.Update(ctx, KindSecret, "a", func(Record) (*Record, error) { return nil, boom }); !errors.Is(err, boom) {
				t.Fatalf("abort: %v", err)
			}
			if got, _ := s.Get(ctx, KindSecret, "a"); string(got.Data) != "hello!" {
				t.Fatalf("after abort: %q", got.Data)
			}

			// Owner index
			if err = s.Create(ctx, Record{Kind: KindSecret, ID: "b", Data: []byte("x"), ExpiresAt: base.Add(2 * time.Hour), Owner: "u@x"}); err != nil {
				t.Fatal(err)
			}
			if err = s.Create(ctx, Record{Kind: KindSecret, ID: "c", Data: []byte("x"), ExpiresAt: base.Add(2 * time.Hour), Owner: "other"}); err != nil {
				t.Fatal(err)
			}
			list, err := s.ListByOwner(ctx, KindSecret, "u@x")
			if err != nil || len(list) != 2 || list[0].ID != "b" {
				t.Fatalf("list: %+v %v", list, err)
			}

			// Delete via update returning nil
			if _, err = s.Update(ctx, KindSecret, "c", func(Record) (*Record, error) { return nil, nil }); err != nil {
				t.Fatal(err)
			}
			if _, err = s.Get(ctx, KindSecret, "c"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("deleted via update: %v", err)
			}
			if d, derr := s.Delete(ctx, KindSecret, "b"); derr != nil || d.ID != "b" {
				t.Fatalf("delete: %+v %v", d, derr)
			}
			if _, err = s.Delete(ctx, KindSecret, "b"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("double delete: %v", err)
			}
			if _, err = s.Update(ctx, KindSecret, "zzz", func(c Record) (*Record, error) { return &c, nil }); !errors.Is(err, ErrNotFound) {
				t.Fatalf("update missing: %v", err)
			}

			// Expiry: invisible after deadline, then swept exactly once.
			now = base.Add(90 * time.Minute)
			if _, err = s.Get(ctx, KindSecret, "a"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("expired get: %v", err)
			}
			if l, _ := s.ListByOwner(ctx, KindSecret, "u@x"); len(l) != 0 {
				t.Fatalf("expired listed: %+v", l)
			}
			swept, err := s.Sweep(ctx, now, 100)
			if err != nil || len(swept) != 1 || swept[0].ID != "a" || string(swept[0].Data) != "hello!" || swept[0].Kind != KindSecret || swept[0].Owner != "u@x" {
				t.Fatalf("sweep: %+v %v", swept, err)
			}
			if again, _ := s.Sweep(ctx, now, 100); len(again) != 0 {
				t.Fatalf("second sweep: %+v", again)
			}
			// ID can be reused after expiry.
			if err := s.Create(ctx, Record{Kind: KindSecret, ID: "a", Data: []byte("new"), ExpiresAt: now.Add(time.Hour)}); err != nil {
				t.Fatalf("recreate: %v", err)
			}
		})
	}
}

// TestConcurrentTake checks that exactly one of many concurrent "take"
// operations (the one-time-secret primitive) wins.
func TestConcurrentTake(t *testing.T) {
	t.Parallel()

	for name, mk := range backends() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			s := mk(t)
			for i := range 20 {
				id := fmt.Sprint(i)
				if err := s.Create(ctx, Record{Kind: KindSecret, ID: id, Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
				var wg sync.WaitGroup
				var mu sync.Mutex
				wins := 0
				for range 8 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						if _, err := s.Delete(ctx, KindSecret, id); err == nil {
							mu.Lock()
							wins++
							mu.Unlock()
						}
					}()
				}
				wg.Wait()
				if wins != 1 {
					t.Fatalf("id %s: %d winners", id, wins)
				}
			}
		})
	}
}

func TestSQLiteRejectsDSNMetacharacters(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"a#b.db", "c%41d.db", "e?f.db"} {
		if s, err := OpenSQLite(filepath.Join(t.TempDir(), name)); err == nil {
			t.Errorf("%q accepted", name)
			if cerr := s.Close(); cerr != nil {
				t.Error(cerr)
			}
		}
	}
}

func TestRedisStaleOwnerIndexIsPruned(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	r, err := OpenRedis("redis://"+mr.Addr(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r)
	ctx := context.Background()
	mustCreate(t, r, Record{Kind: KindSecret, ID: "sec_1", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour), Owner: "o"})
	mr.Del("t:rec:secret:sec_1") // evicted behind our back
	if recs, _ := r.ListByOwner(ctx, KindSecret, "o"); len(recs) != 0 {
		t.Fatal("evicted record listed")
	}
	if m, _ := mr.SMembers("t:own:secret:o"); len(m) != 0 {
		t.Fatalf("stale owner index entry kept: %v", m)
	}
}

func TestRedisHighContention(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	r, err := OpenRedis("redis://"+mr.Addr(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r)
	ctx := context.Background()
	mustCreate(t, r, Record{Kind: KindSecret, ID: "hot", Data: []byte("0"), ExpiresAt: time.Now().Add(time.Hour)})
	var wg sync.WaitGroup
	var fails atomic.Int32
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.Update(ctx, KindSecret, "hot", func(c Record) (*Record, error) {
				n, _ := strconv.Atoi(string(c.Data))
				c.Data = []byte(strconv.Itoa(n + 1))
				return &c, nil
			}); err != nil {
				fails.Add(1)
				t.Log(err)
			}
		}()
	}
	wg.Wait()
	got, _ := r.Get(ctx, KindSecret, "hot")
	if fails.Load() != 0 || string(got.Data) != "200" {
		t.Fatalf("fails=%d value=%s", fails.Load(), got.Data)
	}
}

// Redis credentials: database.username/password override the URL's, the
// idle timeout is applied, and errors never echo the URL or password.
func TestRedisOptions(t *testing.T) {
	t.Parallel()

	opt, err := redisOptions(RedisOptions{URL: "redis://old:oldpw@valkey:6379/2", Username: "hush", Password: "p@ss:w/rd%#?", //nolint:gosec // G101: fake credentials; the test checks they are overridden
		ConnMaxIdleTime: 4 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if opt.Username != "hush" || opt.Password != "p@ss:w/rd%#?" || opt.Addr != "valkey:6379" || opt.DB != 2 || opt.ConnMaxIdleTime != 4*time.Minute {
		t.Fatalf("%+v", opt)
	}
	opt, _ = redisOptions(RedisOptions{URL: "redis://:urlpw@valkey:6379/0"})
	if opt.Password != "urlpw" {
		t.Fatalf("URL password lost: %q", opt.Password)
	}
	for _, bad := range []string{"redis://u:hunter2@[::1", "http://u:hunter2@x", "redis://u:hunter2@/0", "u:hunter2@x:6379"} {
		_, berr := redisOptions(RedisOptions{URL: bad})
		if berr == nil || strings.Contains(berr.Error(), "hunter2") {
			t.Errorf("%q: %v", bad, berr)
		}
	}
	if got := RedactURL("redis://u:hunter2@x:6379/0"); strings.Contains(got, "hunter2") || !strings.Contains(got, "x:6379") {
		t.Errorf("RedactURL = %q", got)
	}
	// A failing ping names the redacted URL, not the password.
	_, err = OpenRedisWith(RedisOptions{URL: "redis://u:hunter2@127.0.0.1:1/0", Password: "s3cr3t-pw"})
	if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "s3cr3t-pw") {
		t.Fatalf("ping error: %v", err)
	}
}

// closeOnCleanup closes c when the test ends and reports a Close error.
func closeOnCleanup(t *testing.T, c interface{ Close() error }) {
	t.Helper()
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
}
