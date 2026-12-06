package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func openTestSQLite(t *testing.T) *SQLite {
	t.Helper()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "batch.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() }) // best effort: some tests close it themselves
	return s
}

type batchStat struct{ ops, bytes int }

// gatedWriter makes the writer wait in its next batch (the "blocker")
// until release is called, and records every batch's size.
type gatedWriter struct {
	mu      sync.Mutex
	batches []batchStat
	blocked chan struct{}
	gate    chan struct{}
	once    sync.Once
	release func()
}

func gateWriter(t *testing.T, s *SQLite) *gatedWriter {
	t.Helper()
	g := &gatedWriter{blocked: make(chan struct{}), gate: make(chan struct{})}
	var rel sync.Once
	g.release = func() { rel.Do(func() { close(g.gate) }) }
	t.Cleanup(g.release)
	h := func(ops, bytes int) {
		g.mu.Lock()
		g.batches = append(g.batches, batchStat{ops, bytes})
		g.mu.Unlock()
		g.once.Do(func() { close(g.blocked); <-g.gate })
	}
	s.batchHook.Store(&h)
	// The blocker: a write the writer takes as its own batch and holds.
	go func() {
		_ = s.Create(bg, Record{Kind: KindReceipt, ID: "blocker", Data: []byte("b"), ExpiresAt: time.Now().Add(time.Hour)})
	}()
	<-g.blocked
	return g
}

func (g *gatedWriter) stats() []batchStat {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]batchStat(nil), g.batches[1:]...) // without the blocker
}

// waitQueued waits until n operations are queued behind the blocker.
func waitQueued(t *testing.T, s *SQLite, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(s.wq) < n {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d operations queued", len(s.wq), n)
		}
		time.Sleep(time.Millisecond)
	}
}

// Concurrent writes share commits: 100 creates queued behind one batch
// commit together.
func TestSQLiteGroupCommit(t *testing.T) {
	t.Parallel()

	s := openTestSQLite(t)
	g := gateWriter(t, s)
	before := s.commits.Load()
	const n = 100
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			errs[i] = s.Create(bg, Record{Kind: KindSecret, ID: "g" + strconv.Itoa(i), Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)})
		})
	}
	waitQueued(t, s, n)
	g.release()
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	if c := s.commits.Load() - before; c > 2 { // the blocker's commit + one for all 100
		t.Fatalf("%d commits for %d creates", c, n)
	}
	if st := g.stats(); len(st) != 1 || st[0].ops != n {
		t.Fatalf("batches %+v", st)
	}
	for i := range n {
		if _, err := s.Get(bg, KindSecret, "g"+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
}

// Inside one batch every operation sees the ones before it: concurrent
// read-modify-write updates stay exact.
func TestSQLiteBatchIsSerial(t *testing.T) {
	t.Parallel()

	s := openTestSQLite(t)
	mustCreate(t, s, Record{Kind: KindQuota, ID: "ctr", Data: []byte("0"), ExpiresAt: time.Now().Add(time.Hour)})
	inc := func(c Record) (*Record, error) {
		n, _ := strconv.Atoi(string(c.Data))
		c.Data = []byte(strconv.Itoa(n + 1))
		return &c, nil
	}
	g := gateWriter(t, s)
	const n = 50
	var wg sync.WaitGroup
	var fails atomic.Int32
	for range n {
		wg.Go(func() {
			if _, err := s.Update(bg, KindQuota, "ctr", inc); err != nil {
				fails.Add(1)
			}
		})
	}
	waitQueued(t, s, n)
	g.release()
	wg.Wait()
	if got, _ := s.Get(bg, KindQuota, "ctr"); fails.Load() != 0 || string(got.Data) != strconv.Itoa(n) {
		t.Fatalf("counter %s, %d failures", got.Data, fails.Load())
	}
	if st := g.stats(); len(st) != 1 || st[0].ops != n {
		t.Fatalf("batches %+v", st)
	}
	// Ungated, many goroutines: still exact.
	for range 200 {
		wg.Go(func() {
			if _, err := s.Update(bg, KindQuota, "ctr", inc); err != nil {
				fails.Add(1)
			}
		})
	}
	wg.Wait()
	if got, _ := s.Get(bg, KindQuota, "ctr"); fails.Load() != 0 || string(got.Data) != strconv.Itoa(n+200) {
		t.Fatalf("counter %s, %d failures", got.Data, fails.Load())
	}
}

// A caller that gives up while its operation is still queued gets its
// context's error at once, and the operation never runs.
func TestSQLiteQueuedCancelledOpNeverRuns(t *testing.T) {
	t.Parallel()

	s := openTestSQLite(t)
	g := gateWriter(t, s)
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error, 1)
	go func() {
		done <- s.Create(ctx, Record{Kind: KindSecret, ID: "cancelled", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)})
	}()
	waitQueued(t, s, 1)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled caller still waiting behind the blocked batch")
	}
	g.release()
	mustCreate(t, s, Record{Kind: KindSecret, ID: "after", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)}) // the writer moved on
	if _, err := s.Get(bg, KindSecret, "cancelled"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cancelled create was applied: %v", err)
	}
}

// The writer itself skips an operation whose context ended before the
// batch runs it (the caller may not have noticed yet).
func TestSQLiteWriterSkipsCancelledOp(t *testing.T) {
	t.Parallel()

	s := openTestSQLite(t)
	ctx, cancel := context.WithCancel(bg)
	cancel()
	ran := false
	op := &writeOp{ctx: ctx, fn: func(context.Context, *sql.Tx) error { ran = true; return nil }, res: make(chan error, 1)}
	s.runBatch([]*writeOp{op})
	if err := <-op.res; !errors.Is(err, context.Canceled) || ran || op.state.Load() != opCancelled {
		t.Fatalf("err=%v ran=%v state=%d", err, ran, op.state.Load())
	}
	// Claimed by its caller first: skipped without an answer.
	op = &writeOp{ctx: bg, fn: func(context.Context, *sql.Tx) error { ran = true; return nil }, res: make(chan error, 1)}
	op.state.Store(opCancelled)
	s.runBatch([]*writeOp{op})
	if ran || len(op.res) != 0 {
		t.Fatal("abandoned op ran or was answered")
	}
}

// Batches are bounded by payload bytes too; one oversized op runs alone.
func TestSQLiteBatchByteBound(t *testing.T) {
	t.Parallel()

	s := openTestSQLite(t)
	g := gateWriter(t, s)
	big := bytes.Repeat([]byte("z"), 3<<20)
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Go(func() {
			if err := s.Create(bg, Record{Kind: KindSecret, ID: "big" + strconv.Itoa(i), Data: big, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Error(err)
			}
		})
	}
	waitQueued(t, s, 5)
	g.release()
	wg.Wait()
	st := g.stats()
	ops := 0
	for _, b := range st {
		ops += b.ops
		if b.bytes > maxBatchBytes {
			t.Fatalf("batch over the byte budget: %+v", st)
		}
	}
	if ops != 5 || len(st) != 3 { // 2+2+1 at 3 MiB each under 8 MiB
		t.Fatalf("batches %+v", st)
	}
}

func TestSQLiteOversizedOpRunsAlone(t *testing.T) {
	t.Parallel()

	s := openTestSQLite(t)
	g := gateWriter(t, s)
	huge := bytes.Repeat([]byte("h"), maxBatchBytes+1)
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := s.Create(bg, Record{Kind: KindSecret, ID: "huge", Data: huge, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Error(err)
		}
	})
	wg.Go(func() {
		if err := s.Create(bg, Record{Kind: KindSecret, ID: "small", Data: []byte("s"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Error(err)
		}
	})
	waitQueued(t, s, 2)
	g.release()
	wg.Wait()
	st := g.stats()
	if len(st) != 2 {
		t.Fatalf("batches %+v", st)
	}
	for _, b := range st {
		if b.bytes > maxBatchBytes && b.ops != 1 {
			t.Fatalf("oversized op shared a batch: %+v", st)
		}
	}
	if got, err := s.Get(bg, KindSecret, "huge"); err != nil || len(got.Data) != len(huge) {
		t.Fatalf("huge: %d %v", len(got.Data), err)
	}
}

// A database error inside a batch rolls it back and re-runs each op on its
// own: the failing op gets its error, the others are applied once.
func TestSQLiteBatchFallbackAfterSQLError(t *testing.T) {
	t.Parallel()

	s := openTestSQLite(t)
	g := gateWriter(t, s)
	boom := errors.New("boom")
	var calls atomic.Int32
	var wg sync.WaitGroup
	var errA, errB, errF error
	wg.Go(func() {
		errA = s.Create(bg, Record{Kind: KindSecret, ID: "fa", Data: []byte("a"), ExpiresAt: time.Now().Add(time.Hour)})
	})
	waitQueued(t, s, 1)
	wg.Go(func() {
		errF = s.write(bg, 0, func(ctx context.Context, tx *sql.Tx) error {
			calls.Add(1)
			if _, err := tx.ExecContext(ctx, `INSERT INTO records(kind,id,data,expires_at,owner) VALUES('secret','partial',x'00',?, '')`, ms(time.Now().Add(time.Hour))); err != nil {
				return sqlFail(err)
			}
			return sqlFail(boom) // after a write: the rollback must undo it
		})
	})
	waitQueued(t, s, 2)
	wg.Go(func() {
		errB = s.Create(bg, Record{Kind: KindSecret, ID: "fb", Data: []byte("b"), ExpiresAt: time.Now().Add(time.Hour)})
	})
	waitQueued(t, s, 3)
	g.release()
	wg.Wait()
	if errA != nil || errB != nil || !errors.Is(errF, boom) {
		t.Fatalf("a=%v b=%v f=%v", errA, errB, errF)
	}
	if calls.Load() != 2 { // in the batch, then alone
		t.Fatalf("failing op ran %d times", calls.Load())
	}
	for _, id := range []string{"fa", "fb"} {
		if _, err := s.Get(bg, KindSecret, id); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if _, err := s.Get(bg, KindSecret, "partial"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rolled-back write visible: %v", err)
	}
	if st := g.stats(); len(st) != 1 || st[0].ops != 3 {
		t.Fatalf("batches %+v", st)
	}
}

// A full disk in a batch fails only the ops that don't fit, each with
// ErrStorageFull.
func TestSQLiteFullPerOp(t *testing.T) {
	t.Parallel()

	s := openTestSQLite(t)
	ctx := context.Background()
	var pages int
	if err := s.db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA max_page_count = "+strconv.Itoa(pages+6)); err != nil {
		t.Fatal(err)
	}
	g := gateWriter(t, s)
	big := bytes.Repeat([]byte("x"), 256<<10)
	type res struct {
		id  string
		err error
	}
	out := make(chan res, 4)
	var wg sync.WaitGroup
	for i, size := range []int{10, 256 << 10, 10, 256 << 10} {
		id := fmt.Sprintf("p%d", i)
		data := []byte("s")
		if size > 10 {
			data = big
		}
		wg.Go(func() {
			out <- res{id, s.Create(ctx, Record{Kind: KindSecret, ID: id, Data: data, ExpiresAt: time.Now().Add(time.Hour)})}
		})
		waitQueued(t, s, i+1)
	}
	g.release()
	wg.Wait()
	close(out)
	for r := range out {
		small := r.id == "p0" || r.id == "p2"
		switch {
		case small && r.err != nil:
			t.Errorf("%s: %v", r.id, r.err)
		case !small && !errors.Is(r.err, ErrStorageFull):
			t.Errorf("%s: want ErrStorageFull, got %v", r.id, r.err)
		}
	}
}

// ":memory:" still works (one connection for reads and writes).
func TestSQLiteInMemory(t *testing.T) {
	t.Parallel()

	s, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	mustCreate(t, s, Record{Kind: KindSecret, ID: "m1", Data: []byte("1"), ExpiresAt: now.Add(time.Hour), Owner: "o"})
	mustCreate(t, s, Record{Kind: KindSecret, ID: "m2", Data: []byte("2"), ExpiresAt: now.Add(-time.Second)})
	if _, err := s.Update(bg, KindSecret, "m1", func(c Record) (*Record, error) { c.Data = []byte("u"); return &c, nil }); err != nil {
		t.Fatal(err)
	}
	if l, err := s.ListByOwner(bg, KindSecret, "o"); err != nil || len(l) != 1 || string(l[0].Data) != "u" {
		t.Fatalf("list %+v %v", l, err)
	}
	n := 0
	if _, _, err := s.ScanSnapshot(bg, KindQuota, "none", KindSecret, func(Record) error { n++; return nil }); err != nil || n != 2 {
		t.Fatalf("scan %d %v", n, err)
	}
	if sw, err := s.Sweep(bg, now, 10); err != nil || len(sw) != 1 || sw[0].ID != "m2" {
		t.Fatalf("sweep %+v %v", sw, err)
	}
	mustDelete(t, s, KindSecret, "m1")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(bg, Record{Kind: KindSecret, ID: "late", Data: []byte("x"), ExpiresAt: now.Add(time.Hour)}); !errors.Is(err, errStoreClosed) {
		t.Fatalf("write after close: %v", err)
	}
}

// Close answers operations still queued instead of leaving callers hanging.
func TestSQLiteCloseAnswersQueued(t *testing.T) {
	t.Parallel()

	s := openTestSQLite(t)
	g := gateWriter(t, s)
	done := make(chan error, 1)
	go func() {
		done <- s.Create(bg, Record{Kind: KindSecret, ID: "q", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)})
	}()
	waitQueued(t, s, 1)
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	g.release()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, errStoreClosed) {
			t.Fatalf("queued op: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued caller hangs after Close")
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
}
