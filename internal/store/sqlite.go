package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite" // pure-Go SQLite driver
)

// SQLite is a Store backed by an embedded SQLite database (WAL mode).
//
// Reads (Get, ListByOwner, CountByOwner, ScanSnapshot, and the existence probe
// in front of Update and Delete) use a pool of read-only connections, which
// WAL lets run concurrently with the writer. Every mutation goes through a
// single writer connection: callers queue their operation and one writer
// goroutine runs up to maxBatch of them (at most maxBatchBytes of payload)
// in one transaction, so a burst of writes costs one commit (group commit).
// Each operation sees the effects of those before it in the batch, so the
// semantics are those of serial execution (Update is an atomic
// compare-and-set, Delete a one-time take).
//
// Outcome: once the writer has started an operation, its caller always
// waits for the definite result (the batch runs with a background context),
// so this store never returns ErrOutcomeUnknown. A caller whose context ends
// while its operation is still queued gets the context's error, and the
// operation never runs.
//
// Checkpoints run PASSIVE-ly from a background connection, so commits don't
// stall on checkpoint I/O; wal_autocheckpoint on the writer stays as a
// backstop that bounds the WAL if the background checkpoints fall behind.
//
// WAL restarts: SQLite only starts writing the WAL from its beginning again
// when a write transaction begins while every frame has been copied into
// the database. Under sustained writes the background checkpoints never
// see that moment (the writer appends while they copy), so the WAL used to
// grow to the backstop, where the writer itself checkpointed a ~200 MB WAL
// inline: a commit stall of hundreds of milliseconds every second or so.
// Now, once the WAL holds walRestartFrames frames, the background
// checkpointer catches up pass by pass and then asks the writer for a
// restart point: between two batches the writer runs a PASSIVE checkpoint
// of its own, which only copies the few frames of the last pass, and its
// next transaction restarts the WAL.
type SQLite struct {
	db   *sql.DB // the single writer connection (transactions, sweeps)
	path string  // the database file ("" for ":memory:")
	rd   *sql.DB // read-only pool (== db for ":memory:")
	ck   *sql.DB // background checkpoints (nil for ":memory:")

	get, ins, sel, upd, del *sql.Stmt // get on rd, the rest on db

	wq     chan *writeOp
	stop   chan struct{}
	done   chan struct{} // writer exited
	ckDone chan struct{} // checkpointer exited (nil without one)
	// restartReq: the checkpointer asks the writer for a restart point;
	// the writer closes the channel it receives once it has run one.
	restartReq chan chan struct{}

	closeOnce sync.Once
	closeErr  error

	// restarts counts the writer's restart-point checkpoints (tests).
	restarts atomic.Int64
	// commits counts committed write transactions (tests, checkpoint pacing).
	commits atomic.Int64
	// batchHook, when set (tests), runs in the writer before each batch
	// with its operation count and payload bytes.
	batchHook atomic.Pointer[func(ops, bytes int)]
}

// sqliteSchema: a rowid table, with data as its last column. Keyed by
// (kind, id) alone (WITHOUT ROWID), a record's payload sat in the key's
// B-tree: a large record overflowed its page, and every key comparison
// on the way to a lookup or an insert read the whole record from its
// overflow pages (lookups ~10x slower once 32 KiB secrets were stored).
// Now the key index holds only (kind, id, rowid), new rows append at the
// end of the table, and the small columns are read without touching the
// data's overflow pages.
const sqliteSchema = `
CREATE TABLE IF NOT EXISTS records (
  kind       TEXT    NOT NULL,
  id         TEXT    NOT NULL,
  expires_at INTEGER NOT NULL, -- unix milliseconds
  owner      TEXT    NOT NULL DEFAULT '',
  data       BLOB    NOT NULL,
  PRIMARY KEY (kind, id)
);
CREATE INDEX IF NOT EXISTS records_expires ON records (expires_at);
CREATE INDEX IF NOT EXISTS records_owner ON records (kind, owner) WHERE owner <> '';
`

// Group-commit bounds: operations and payload bytes per transaction. A
// single operation larger than maxBatchBytes still runs (alone).
const (
	maxBatch      = 256
	maxBatchBytes = 8 << 20
)

// sqlitePragmas apply to every connection: an 8 MiB page cache each.
const sqlitePragmas = "&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)&_pragma=cache_size(-8192)&_pragma=temp_store(memory)"

// sqliteWriterPragmas: the WAL backstop. The writer checkpoints inline only
// once the WAL reaches 50000 pages (~200 MB); after a checkpoint the WAL
// file is truncated to 64 MiB.
const sqliteWriterPragmas = "&_pragma=wal_autocheckpoint(50000)&_pragma=journal_size_limit(67108864)&_txlock=immediate"

// checkpointEvery paces the background PASSIVE checkpoints (a variable for
// tests). Short passes keep the database's dirty pages, which the syncer
// flushes and a WAL restart must find flushed, few: with synchronous=FULL
// the writer's own fsync per commit competes with those flushes. Measured
// under sustained 1 KiB creates (10 s, 64 connections): every 100 ms gave
// p99 28 ms, p99.9 40 ms, max 49 ms; every 25 ms p99 18, p99.9 23, max 28
// (at ~20 % less peak throughput); without the syncer p99 was 4 ms but
// restarts stalled the writer for 0.2-0.7 s.
var checkpointEvery = 25 * time.Millisecond

// walRestartFrames: from this many WAL frames (64 MiB at the default 4 KiB
// page size, journal_size_limit) the checkpointer arranges a WAL restart.
// catchUpFrames: a background pass that copied at most this many frames
// has caught up with the writer, so the writer's own pass is as short; the
// checkpointer runs at most maxCatchUpPasses passes back to back for that
// (a slow disk may never catch up with a fast writer). Variables for tests.
var (
	walRestartFrames int64 = 16384
	catchUpFrames    int64 = 1024
	maxCatchUpPasses       = 4
)

var errStoreClosed = errors.New("store: closed")

func OpenSQLite(path string) (*SQLite, error) {
	// The path is embedded in a URI DSN: '?' and '#' would silently cut off
	// the pragmas (WAL, busy timeout, immediate transactions) and '%' would
	// be decoded.
	if strings.ContainsAny(path, "?#%") {
		return nil, fmt.Errorf("sqlite path %q must not contain '?', '#' or '%%'", path)
	}
	mem := path == ":memory:"
	if !mem {
		// The default (data/hush.db) lives in a directory of its own.
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("sqlite: create the database directory: %w", err)
		}
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)%s%s", path, sqlitePragmas, sqliteWriterPragmas)
	if mem {
		dsn = "file::memory:?_txlock=immediate"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// A single writer connection, kept forever (per-connection pragmas,
	// prepared statements; an in-memory database lives in it).
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxIdleTime(0)
	db.SetConnMaxLifetime(0)
	if _, err = db.ExecContext(context.Background(), sqliteSchema); err != nil {
		_ = db.Close() // best effort: the schema error is what we report
		return nil, fmt.Errorf("init schema: %w", err)
	}
	s := &SQLite{db: db, rd: db, wq: make(chan *writeOp, 4*maxBatch), stop: make(chan struct{}), done: make(chan struct{}),
		restartReq: make(chan chan struct{})}
	if !mem {
		s.path = path
	}
	if !mem {
		if s.rd, err = sql.Open("sqlite", fmt.Sprintf("file:%s?_pragma=query_only(1)%s", path, sqlitePragmas)); err != nil {
			_ = db.Close()
			return nil, err
		}
		n := runtime.GOMAXPROCS(0) * 2
		s.rd.SetMaxOpenConns(n)
		s.rd.SetMaxIdleConns(n)
		s.rd.SetConnMaxIdleTime(0)
		if s.ck, err = sql.Open("sqlite", fmt.Sprintf("file:%s?_pragma=busy_timeout(1000)", path)); err != nil {
			_ = s.closeDBs() // best effort: the open error is what we report
			return nil, err
		}
		s.ck.SetMaxOpenConns(1)
	}
	if err := s.prepare(); err != nil {
		_ = s.closeDBs() // best effort: the prepare error is what we report
		return nil, err
	}
	go s.writer()
	if s.ck != nil {
		s.ckDone = make(chan struct{})
		go s.checkpointer()
	}
	return s, nil
}

func (s *SQLite) prepare() error {
	var err error
	prep := func(db *sql.DB, q string) *sql.Stmt {
		if err != nil {
			return nil
		}
		var st *sql.Stmt
		st, err = db.PrepareContext(context.Background(), q)
		return st
	}
	s.get = prep(s.rd, `SELECT `+cols+` FROM records WHERE kind=? AND id=? AND expires_at>?`)
	// One statement: insert, or replace an expired-but-unswept record with
	// the same key; a live one makes the upsert a no-op (0 rows) -> ErrExists.
	s.ins = prep(s.db, `INSERT INTO records(kind,id,data,expires_at,owner) VALUES(?,?,?,?,?)
ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data, expires_at=excluded.expires_at, owner=excluded.owner
WHERE records.expires_at<=?`)
	s.sel = prep(s.db, `SELECT `+cols+` FROM records WHERE kind=? AND id=? AND expires_at>?`)
	s.upd = prep(s.db, `UPDATE records SET data=?, expires_at=?, owner=? WHERE kind=? AND id=?`)
	s.del = prep(s.db, `DELETE FROM records WHERE kind=? AND id=?`)
	if err != nil {
		return fmt.Errorf("prepare statements: %w", err)
	}
	return nil
}

func ms(t time.Time) int64 { return t.UnixMilli() }

// ---- group commit ----

// writeOp states: a queued op is claimed by the writer (running) or
// abandoned by its caller (cancelled), never both.
const (
	opQueued int32 = iota
	opRunning
	opCancelled
)

type writeOp struct {
	ctx   context.Context
	fn    func(ctx context.Context, tx *sql.Tx) error
	size  int // payload bytes (batch budget)
	state atomic.Int32
	res   chan error // buffered: the writer never blocks on it
}

// sqlFailure marks a database error inside a batched operation (as opposed
// to a semantic result such as ErrExists, ErrNotFound or an UpdateFunc
// error, which writes nothing): the batch is rolled back and its
// operations re-run one by one.
type sqlFailure struct{ err error }

func (e *sqlFailure) Error() string { return e.err.Error() }
func (e *sqlFailure) Unwrap() error { return e.err }

func sqlFail(err error) error {
	if err == nil {
		return nil
	}
	return &sqlFailure{err: err}
}

// result maps an operation's error for its caller.
func result(err error) error {
	var sf *sqlFailure
	if errors.As(err, &sf) {
		err = sf.err
	}
	return sqliteErr(err)
}

// write queues fn for the writer and waits for its outcome. size is the
// operation's payload, for the batch byte budget.
func (s *SQLite) write(ctx context.Context, size int, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	op := &writeOp{ctx: ctx, fn: fn, size: size, res: make(chan error, 1)}
	select {
	case s.wq <- op:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.stop:
		return errStoreClosed
	}
	select {
	case err := <-op.res:
		return err
	case <-ctx.Done():
		if op.state.CompareAndSwap(opQueued, opCancelled) {
			return ctx.Err() // never runs
		}
		return <-op.res // already running: wait for the definite result
	case <-s.done:
		if op.state.CompareAndSwap(opQueued, opCancelled) {
			return errStoreClosed
		}
		return <-op.res
	}
}

func (s *SQLite) writer() {
	defer close(s.done)
	var carry *writeOp
	batch := make([]*writeOp, 0, maxBatch)
	for {
		batch = batch[:0]
		first := carry
		carry = nil
		if first == nil {
			select {
			case first = <-s.wq:
			case ack := <-s.restartReq:
				s.restartPoint(ack)
				continue
			case <-s.stop:
				s.drain()
				return
			}
		} else {
			select {
			case ack := <-s.restartReq: // between two batches
				s.restartPoint(ack)
			default:
			}
		}
		batch = append(batch, first)
		bytes := first.size
	fill:
		for len(batch) < maxBatch {
			select {
			case op := <-s.wq:
				if bytes+op.size > maxBatchBytes {
					carry = op // next batch
					break fill
				}
				batch = append(batch, op)
				bytes += op.size
			default:
				break fill
			}
		}
		if h := s.batchHook.Load(); h != nil {
			(*h)(len(batch), bytes)
		}
		s.runBatch(batch)
	}
}

// drain answers every operation still queued at Close.
func (s *SQLite) drain() {
	for {
		select {
		case op := <-s.wq:
			if op.state.CompareAndSwap(opQueued, opCancelled) {
				op.res <- errStoreClosed
			}
		default:
			return
		}
	}
}

// runBatch claims the batch's operations (skipping those whose caller
// gave up or whose context has already ended), runs them in one
// transaction and answers each.
func (s *SQLite) runBatch(batch []*writeOp) {
	ops := make([]*writeOp, 0, len(batch))
	for _, op := range batch {
		if err := op.ctx.Err(); err != nil {
			if op.state.CompareAndSwap(opQueued, opCancelled) {
				op.res <- err
			}
			continue
		}
		if op.state.CompareAndSwap(opQueued, opRunning) {
			ops = append(ops, op)
		}
	}
	if len(ops) == 0 {
		return
	}
	errs := make([]error, len(ops))
	if ferr := s.runTx(ops, errs); ferr != nil {
		if len(ops) == 1 {
			errs[0] = ferr
		} else {
			// Rolled back: run each operation in its own transaction, so
			// one failing operation (e.g. a full disk for a large record)
			// doesn't fail the others.
			for i, op := range ops {
				errs[i] = s.tx(context.Background(), op.fn)
			}
		}
	}
	for i, op := range ops {
		op.res <- result(errs[i])
	}
}

// runTx runs ops in one transaction, filling errs with their semantic
// results. On a database error (BEGIN, any operation, COMMIT) it rolls
// back and returns that error; nothing of the batch is applied then.
func (s *SQLite) runTx(ops []*writeOp, errs []error) error {
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	for i, op := range ops {
		err := op.fn(context.Background(), tx)
		var sf *sqlFailure
		if errors.As(err, &sf) {
			_ = tx.Rollback() // SQLite may have rolled back already (e.g. SQLITE_FULL)
			return err
		}
		errs[i] = err
	}
	if err := tx.Commit(); err != nil {
		_ = tx.Rollback() // best effort; the commit error is what counts
		return err
	}
	s.commits.Add(1)
	return nil
}

func (s *SQLite) checkpointer() {
	defer close(s.ckDone)
	t := time.NewTicker(checkpointEvery)
	defer t.Stop()
	// SQLite syncs the database file only in a checkpoint that reaches the
	// end of the WAL, which under sustained writes is the writer's restart
	// point (or the backstop): it would flush every page the background
	// passes copied since the last time, hundreds of milliseconds' worth of
	// random writes. A syncer flushes them as the passes copy them, beside
	// the passes so as not to slow them down. Best effort: SQLite's own
	// syncs are what durability rests on; without the file the writer's
	// checkpoints are only slower.
	dirty := make(chan struct{}, 1)
	var syncer sync.WaitGroup
	defer syncer.Wait()
	if db, err := os.Open(s.path); err == nil {
		syncer.Go(func() {
			defer func() { _ = db.Close() }() // read-only: nothing to flush on close
			for {
				select {
				case <-s.stop:
					return
				case <-dirty:
					_ = db.Sync()
				}
			}
		})
	}
	last, prevDone, extra := int64(-1), int64(0), 0
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
		}
		for {
			n := s.commits.Load()
			if n == last {
				break
			}
			last = n
			// PASSIVE never blocks the writer or readers; a busy
			// checkpoint just does less this round.
			var busy, log, done int64
			if err := s.ck.QueryRowContext(context.Background(), "PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &log, &done); err != nil {
				break
			}
			copied := done - prevDone
			if done < prevDone { // the WAL restarted since the last pass
				copied = done
			}
			prevDone = done
			if copied > 0 {
				select {
				case dirty <- struct{}{}:
				default: // a sync is pending anyway
				}
			}
			if log < walRestartFrames || done != log {
				break // small WAL, or a reader still needs old frames: paced by the ticker
			}
			if copied > catchUpFrames && extra < maxCatchUpPasses {
				extra++
				continue // catch up first: the next pass copies only what this one let pile up
			}
			extra = 0
			if !s.requestRestart() {
				return
			}
			break
		}
	}
}

// walPath is the WAL file's path (tests).
func (s *SQLite) walPath() string { return s.path + "-wal" }

// requestRestart asks the writer for a restart point and waits until it
// has run one; false once the store is closing.
func (s *SQLite) requestRestart() bool {
	ack := make(chan struct{})
	select {
	case s.restartReq <- ack:
	case <-s.stop:
		return false
	}
	select {
	case <-ack:
		return true
	case <-s.stop:
		return false
	}
}

// restartPoint runs on the writer between batches: a PASSIVE checkpoint on
// the writer's connection copies the frames committed since the
// checkpointer's last pass (it has caught up, so they are few), after
// which the writer's next transaction starts the WAL from its beginning
// (and trims the file to journal_size_limit). Durability is unchanged: a
// checkpoint only copies committed frames into the database. A failure is
// harmless; the backstop still bounds the WAL.
func (s *SQLite) restartPoint(ack chan struct{}) {
	_, _ = s.db.ExecContext(context.Background(), "PRAGMA wal_checkpoint(PASSIVE)")
	s.restarts.Add(1)
	close(ack)
}

// ---- Store ----

func (s *SQLite) Create(ctx context.Context, r Record) error {
	now := ms(Now())
	return s.write(ctx, len(r.Data), func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.StmtContext(ctx, s.ins).ExecContext(ctx, r.Kind, r.ID, r.Data, ms(r.ExpiresAt), r.Owner, now)
		if err != nil {
			return sqlFail(err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return sqlFail(err)
		}
		if n == 0 {
			return ErrExists
		}
		return nil
	})
}

func scan(row interface{ Scan(...any) error }) (Record, error) {
	var r Record
	var exp int64
	var kind string
	if err := row.Scan(&kind, &r.ID, &r.Data, &exp, &r.Owner); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return r, ErrNotFound
		}
		return r, err
	}
	r.Kind = Kind(kind)
	r.ExpiresAt = time.UnixMilli(exp)
	return r, nil
}

// scanTx reads a live record inside a batch; database errors are marked.
func (s *SQLite) scanTx(ctx context.Context, tx *sql.Tx, kind Kind, id string, now int64) (Record, error) {
	r, err := scan(tx.StmtContext(ctx, s.sel).QueryRowContext(ctx, kind, id, now))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return r, sqlFail(err)
	}
	return r, err
}

const cols = `kind,id,data,expires_at,owner`

func (s *SQLite) Get(ctx context.Context, kind Kind, id string) (Record, error) {
	return scan(s.get.QueryRowContext(ctx, kind, id, ms(Now())))
}

func (s *SQLite) Update(ctx context.Context, kind Kind, id string, fn UpdateFunc) (Record, error) {
	// A miss needs no write lock: random-ID floods never queue behind the
	// writer.
	probe, err := s.Get(ctx, kind, id)
	if err != nil {
		return Record{}, err
	}
	now := ms(Now())
	var out Record
	err = s.write(ctx, len(probe.Data), func(ctx context.Context, tx *sql.Tx) error {
		out = Record{}
		cur, serr := s.scanTx(ctx, tx, kind, id, now)
		if serr != nil {
			return serr
		}
		next, ferr := fn(cur)
		if ferr != nil {
			return ferr
		}
		if next == nil {
			_, derr := tx.StmtContext(ctx, s.del).ExecContext(ctx, kind, id)
			return sqlFail(derr)
		}
		next.Kind, next.ID = kind, id
		if _, uerr := tx.StmtContext(ctx, s.upd).ExecContext(ctx, next.Data, ms(next.ExpiresAt), next.Owner, kind, id); uerr != nil {
			return sqlFail(uerr)
		}
		out = *next
		return nil
	})
	if err != nil {
		return Record{}, err
	}
	return out, nil
}

func (s *SQLite) Delete(ctx context.Context, kind Kind, id string) (Record, error) {
	if _, err := s.Get(ctx, kind, id); err != nil {
		return Record{}, err
	}
	now := ms(Now())
	var out Record
	err := s.write(ctx, 0, func(ctx context.Context, tx *sql.Tx) error {
		out = Record{}
		r, err := s.scanTx(ctx, tx, kind, id, now)
		if err != nil {
			return err
		}
		if _, err = tx.StmtContext(ctx, s.del).ExecContext(ctx, kind, id); err != nil {
			return sqlFail(err)
		}
		out = r
		return nil
	})
	if err != nil {
		return Record{}, err
	}
	return out, nil
}

func (s *SQLite) ListByOwner(ctx context.Context, kind Kind, owner string) ([]Record, error) {
	if owner == "" {
		return nil, nil
	}
	rows, err := s.rd.QueryContext(ctx, `SELECT `+cols+` FROM records WHERE kind=? AND owner=? AND expires_at>? ORDER BY expires_at DESC LIMIT ?`, kind, owner, ms(Now()), ListLimit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }() // read-only query: rows.Err reports what matters
	var out []Record
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLite) CountByOwner(ctx context.Context, kind Kind, owner string) (int, error) {
	if owner == "" {
		return 0, nil
	}
	var n int
	err := s.rd.QueryRowContext(ctx, `SELECT COUNT(*) FROM records WHERE kind=? AND owner=? AND expires_at>?`, kind, owner, ms(Now())).Scan(&n)
	return n, err
}

// ScanSnapshot reads the reference record and every record of kind
// (expired-but-unswept ones included) in one read transaction: WAL gives it
// a snapshot as of its first read, and writers are not blocked while it
// runs (checkpoints cannot pass it, so the WAL grows meanwhile; ":memory:"
// has a single connection, so writes wait for the scan there). fn runs as
// the rows stream in.
func (s *SQLite) ScanSnapshot(ctx context.Context, refKind Kind, refID string, kind Kind, fn func(Record) error) (Record, bool, error) {
	tx, err := s.rd.BeginTx(ctx, nil)
	if err != nil {
		return Record{}, false, err
	}
	defer func() { _ = tx.Rollback() }() // read-only: nothing to commit
	ref, err := scan(tx.QueryRowContext(ctx, `SELECT `+cols+` FROM records WHERE kind=? AND id=? AND expires_at>?`, refKind, refID, ms(Now())))
	found := err == nil
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Record{}, false, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+cols+` FROM records WHERE kind=?`, kind)
	if err != nil {
		return Record{}, false, err
	}
	defer func() { _ = rows.Close() }() // read-only query: rows.Err reports what matters
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return Record{}, false, err
		}
		if err := fn(r); err != nil {
			return Record{}, false, err
		}
	}
	if err := rows.Err(); err != nil {
		return Record{}, false, err
	}
	return ref, found, nil
}

// Sweep runs directly on the writer connection (serialised with the
// batches by the single connection).
func (s *SQLite) Sweep(ctx context.Context, now time.Time, limit int) ([]Record, error) {
	var out []Record
	err := s.tx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		out = out[:0]
		rows, err := tx.QueryContext(ctx, `DELETE FROM records WHERE (kind,id) IN (SELECT kind,id FROM records WHERE expires_at<=? AND kind<>? LIMIT ?) RETURNING `+cols, ms(now), KindMeta, limit)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }() // on early return; idempotent, the tx is rolled back anyway
		for rows.Next() {
			r, err := scan(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return rows.Close()
	})
	return out, err
}

// tx runs fn in its own transaction on the writer connection.
func (s *SQLite) tx(ctx context.Context, fn func(context.Context, *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result(err)
	}
	if err := fn(ctx, tx); err != nil {
		_ = tx.Rollback() // fn's error is what we report; database/sql discards a connection whose rollback failed
		return result(err)
	}
	if err := tx.Commit(); err != nil {
		return result(err)
	}
	s.commits.Add(1)
	return nil
}

// sqliteFull is SQLITE_FULL (the primary result code; extended codes keep
// it in the low byte).
const sqliteFull = 13

// sqliteErr maps a full disk (SQLITE_FULL) to ErrStorageFull, so callers
// answer 507 storage_full rather than a retryable 503.
func sqliteErr(err error) error {
	if errors.Is(err, ErrStorageFull) {
		return err // already mapped
	}
	var se *sqlite.Error
	if errors.As(err, &se) && se.Code()&0xff == sqliteFull {
		return fmt.Errorf("%w: %w", ErrStorageFull, err)
	}
	return err
}

func (s *SQLite) Ping(ctx context.Context) error { return s.rd.PingContext(ctx) }

// Close stops the writer (answering operations still queued) and the
// checkpointer, then closes the connections. Later calls return the same
// result.
func (s *SQLite) Close() error {
	s.closeOnce.Do(func() {
		close(s.stop)
		<-s.done
		if s.ckDone != nil {
			<-s.ckDone
		}
		var errs []error
		for _, st := range []*sql.Stmt{s.get, s.ins, s.sel, s.upd, s.del} {
			if st != nil {
				errs = append(errs, st.Close())
			}
		}
		s.closeErr = errors.Join(append(errs, s.closeDBs())...)
	})
	return s.closeErr
}

func (s *SQLite) closeDBs() error {
	var errs []error
	if s.ck != nil {
		errs = append(errs, s.ck.Close())
	}
	if s.rd != nil && s.rd != s.db {
		errs = append(errs, s.rd.Close())
	}
	return errors.Join(append(errs, s.db.Close())...)
}
