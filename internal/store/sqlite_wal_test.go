package store

import (
	"crypto/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Under sustained writes the WAL restarts at walRestartFrames instead of
// growing to the wal_autocheckpoint backstop (50000 frames, ~200 MB), where
// the writer used to checkpoint the whole WAL inline: a stall of hundreds
// of milliseconds under load (the p99.9 of a create benchmark).
func TestSQLiteWALRestartsUnderSustainedWrites(t *testing.T) {
	// Not parallel: lowers the package-level restart thresholds.
	oldRestart, oldCatchUp, oldEvery := walRestartFrames, catchUpFrames, checkpointEvery
	walRestartFrames, catchUpFrames, checkpointEvery = 512, 64, 2*time.Millisecond // 2 MiB of 4 KiB pages
	t.Cleanup(func() { walRestartFrames, catchUpFrames, checkpointEvery = oldRestart, oldCatchUp, oldEvery })

	s := openTestSQLite(t)
	wal := s.walPath()
	data := make([]byte, 16<<10)
	_, _ = rand.Read(data)
	exp := time.Now().Add(time.Hour)

	// Writers keep the queue full (so the writer never idles at a moment
	// the WAL happens to be fully copied) until 64 MiB were written; a
	// sampler records the WAL file's largest size.
	const total = 64 << 20
	var written, seq atomic.Int64
	var maxWAL atomic.Int64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			if fi, err := os.Stat(wal); err == nil && fi.Size() > maxWAL.Load() {
				maxWAL.Store(fi.Size())
			}
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for written.Add(int64(len(data))) <= total {
				id := strconv.FormatInt(seq.Add(1), 10)
				if err := s.Create(bg, Record{Kind: KindSecret, ID: id, Data: data, ExpiresAt: exp}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	close(stop)
	<-sampled
	t.Logf("WAL at most %d KiB; %d restart points, %d commits", maxWAL.Load()>>10, s.restarts.Load(), s.commits.Load())
	if s.restarts.Load() == 0 {
		t.Error("the writer never took a restart point")
	}
	// Restarts from 2 MiB on, plus what piles up while the checkpointer
	// catches up (the most on a slow disk); without them the WAL holds all
	// the data written.
	if m := maxWAL.Load(); m > 48<<20 {
		t.Errorf("the WAL grew to %d MiB", m>>20)
	}
}

// Records live in a rowid table with data as the last column: keyed
// WITHOUT ROWID, a lookup's key comparisons read whole large records from
// their overflow pages (misses ~10x slower once 32 KiB secrets were
// stored; BenchmarkSQLiteMiss), and with data before the small columns
// reading expires_at walked the overflow chain.
func TestSQLiteRecordsLayout(t *testing.T) {
	t.Parallel()
	s := openTestSQLite(t)
	var ddl string
	if err := s.rd.QueryRowContext(bg, `SELECT sql FROM sqlite_master WHERE type='table' AND name='records'`).Scan(&ddl); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToUpper(ddl), "WITHOUT ROWID") {
		t.Errorf("records is a WITHOUT ROWID table: %s", ddl)
	}
	rows, err := s.rd.QueryContext(bg, `SELECT name FROM pragma_table_info('records') ORDER BY cid`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }() // read-only query: rows.Err reports what matters
	var cols []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(cols) == 0 || cols[len(cols)-1] != "data" {
		t.Errorf("columns %v: data must come last", cols)
	}
}
