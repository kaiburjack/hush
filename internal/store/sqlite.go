package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite" // pure-Go SQLite driver
)

// SQLite is a Store backed by an embedded SQLite database (WAL mode).
//
// Reads (Get, ListByOwner, CountByOwner, ScanKind, and the existence probe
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
type SQLite struct {
	db *sql.DB // the single writer connection (transactions, sweeps)
	rd *sql.DB // read-only pool (== db for ":memory:")
	ck *sql.DB // background checkpoints (nil for ":memory:")

	get, ins, sel, upd, del *sql.Stmt // get on rd, the rest on db

	wq     chan *writeOp
	stop   chan struct{}
	done   chan struct{} // writer exited
	ckDone chan struct{} // checkpointer exited (nil without one)

	closeOnce sync.Once
	closeErr  error

	// commits counts committed write transactions (tests, checkpoint pacing).
	commits atomic.Int64
	// batchHook, when set (tests), runs in the writer before each batch
	// with its operation count and payload bytes.
	batchHook atomic.Pointer[func(ops, bytes int)]
}

const sqliteSchema = `
CREATE TABLE IF NOT EXISTS records (
  kind       TEXT    NOT NULL,
  id         TEXT    NOT NULL,
  data       BLOB    NOT NULL,
  expires_at INTEGER NOT NULL, -- unix milliseconds
  owner      TEXT    NOT NULL DEFAULT '',
  PRIMARY KEY (kind, id)
) WITHOUT ROWID;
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
const sqlitePragmas = "&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-8192)&_pragma=temp_store(memory)"

// sqliteWriterPragmas: the WAL backstop. The writer checkpoints inline only
// once the WAL reaches 50000 pages (~200 MB); after a checkpoint the WAL
// file is truncated to 64 MiB.
const sqliteWriterPragmas = "&_pragma=wal_autocheckpoint(50000)&_pragma=journal_size_limit(67108864)&_txlock=immediate"

// checkpointEvery paces the background PASSIVE checkpoints.
const checkpointEvery = 100 * time.Millisecond

var errStoreClosed = errors.New("store: closed")

func OpenSQLite(path string) (*SQLite, error) {
	// The path is embedded in a URI DSN: '?' and '#' would silently cut off
	// the pragmas (WAL, busy timeout, immediate transactions) and '%' would
	// be decoded.
	if strings.ContainsAny(path, "?#%") {
		return nil, fmt.Errorf("sqlite path %q must not contain '?', '#' or '%%'", path)
	}
	mem := path == ":memory:"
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
	s := &SQLite{db: db, rd: db, wq: make(chan *writeOp, 4*maxBatch), stop: make(chan struct{}), done: make(chan struct{})}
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
			case <-s.stop:
				s.drain()
				return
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
	last := int64(-1)
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			if n := s.commits.Load(); n != last {
				last = n
				// PASSIVE never blocks the writer or readers; a busy
				// checkpoint just does less this round.
				_, _ = s.ck.ExecContext(context.Background(), "PRAGMA wal_checkpoint(PASSIVE)")
			}
		}
	}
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

// scanPage bounds one ScanKind query, so no read transaction stays open
// (pinning the WAL) for a whole scan.
const scanPage = 1000

// ScanKind visits every stored record of kind (expired-but-unswept ones
// included), in pages ordered by ID; fn runs between pages' queries.
func (s *SQLite) ScanKind(ctx context.Context, kind Kind, fn func(Record) error) error {
	after := ""
	for {
		page, err := s.scanKindPage(ctx, kind, after)
		if err != nil {
			return err
		}
		for _, r := range page {
			if err := fn(r); err != nil {
				return err
			}
		}
		if len(page) < scanPage {
			return nil
		}
		after = page[len(page)-1].ID
	}
}

func (s *SQLite) scanKindPage(ctx context.Context, kind Kind, after string) ([]Record, error) {
	rows, err := s.rd.QueryContext(ctx, `SELECT `+cols+` FROM records WHERE kind=? AND id>? ORDER BY id LIMIT ?`, kind, after, scanPage)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }() // read-only query: rows.Err reports what matters
	out := make([]Record, 0, scanPage)
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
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
