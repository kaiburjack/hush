package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/HBTGmbH/hush/internal/logging"
)

// Redis is a Store backed by Redis or Valkey (single node / sentinel; not cluster).
//
// Layout (P = prefix):
//
//	P rec:{kind}:{id}        hash {d: data, e: expiry unix ms, o: owner}; PEXPIREAT expiry+grace
//	                         (KindMeta records: no TTL and not in P exp)
//	P exp                    zset member "{kind}:{id}" score expiry ms (drives Sweep)
//	P own:{kind}:{owner}     set of ids
type Redis struct {
	c      *redis.Client
	prefix string
}

// redisGrace is a safety net only: Sweep normally removes expired records
// (and reports them for audit/webhooks) within seconds. The native TTL makes
// sure expired ciphertext doesn't linger forever if no Hush instance runs
// for a long time. It must be long enough that a normal outage never lets
// Redis drop a record before Sweep has reported it.
const redisGrace = 7 * 24 * time.Hour

// RedisOptions configures OpenRedisWith.
type RedisOptions struct {
	URL      string // redis:// or rediss://
	Username string // overrides the URL's user when set
	Password string // overrides the URL's password when set
	Prefix   string
	// ConnMaxIdleTime closes pooled connections idle this long (keep it
	// below the server's "timeout"); 0 = go-redis default.
	ConnMaxIdleTime time.Duration
}

func OpenRedis(url, prefix string) (*Redis, error) {
	return OpenRedisWith(RedisOptions{URL: url, Prefix: prefix})
}

// errBadRedisURL never echoes the URL, which may contain a password.
var errBadRedisURL = errors.New("invalid redis URL (value not shown: it may contain credentials)")

// redisOptions parses o into go-redis options. Credentials are applied to
// the parsed options rather than spliced into the URL text, so no escaping
// can go wrong, and errors never include the URL.
func redisOptions(o RedisOptions) (*redis.Options, error) {
	u, err := neturl.Parse(o.URL)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Host == "" {
		return nil, errBadRedisURL
	}
	opt, err := redis.ParseURL(o.URL)
	if err != nil {
		return nil, errBadRedisURL
	}
	if o.Username != "" {
		opt.Username = o.Username
	}
	if o.Password != "" {
		opt.Password = o.Password
	}
	if o.ConnMaxIdleTime > 0 {
		opt.ConnMaxIdleTime = o.ConnMaxIdleTime
	}
	// No implicit retries: go-redis would re-send a command (even EXEC) after
	// an EOF on its reply, double-applying a consume. Idempotent reads are
	// retried explicitly (retryRead); mutations never after the write.
	opt.MaxRetries = -1
	opt.DialTimeout = 5 * time.Second
	opt.ReadTimeout = 3 * time.Second
	opt.WriteTimeout = 3 * time.Second
	opt.PoolTimeout = 4 * time.Second
	opt.ContextTimeoutEnabled = true
	return opt, nil
}

// transient reports connection-level failures (dial errors, timeouts,
// pool timeouts, a connection closed before the reply): no reply was
// received, so the command's effect is unknown.
func transient(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, redis.ErrPoolTimeout) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE) || errors.As(err, &ne)
}

// readRetries bounds retries of idempotent reads.
const readRetries = 2

// retryRead runs an idempotent read, retrying transient failures up to
// readRetries times with full-jitter backoff (10 ms .. 200 ms), bounded by ctx.
func retryRead(ctx context.Context, fn func() error) error {
	err := fn()
	for i := 0; i < readRetries && transient(err) && ctx.Err() == nil; i++ {
		ceil := min(200*time.Millisecond, 10*time.Millisecond<<i)
		sleep := 10*time.Millisecond + time.Duration(rand.Int64N(int64(ceil))) //nolint:gosec // G404: backoff jitter needs no unpredictability
		select {
		case <-ctx.Done():
			return err
		case <-time.After(sleep):
		}
		err = fn()
	}
	return err
}

// outcome maps an error from EXEC: a transient failure there means the
// transaction may or may not have been applied.
func outcome(err error) error {
	if transient(err) {
		return fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
	}
	return oom(err)
}

// oom maps Redis's "OOM command not allowed when used memory > 'maxmemory'"
// (maxmemory with noeviction) to ErrStorageFull.
func oom(err error) error {
	if err != nil && strings.Contains(err.Error(), "OOM ") {
		return fmt.Errorf("%w: %w", ErrStorageFull, err)
	}
	return err
}

// RedactURL returns s with any userinfo replaced, for logs and errors.
func RedactURL(s string) string {
	u, err := neturl.Parse(s)
	if err != nil {
		return "(unparsable URL)"
	}
	if u.User != nil {
		u.User = neturl.User("REDACTED")
	}
	return u.String()
}

// redisLogger routes go-redis's internal messages (pool dial failures,
// reconnects) to slog at Warn, sampled so an outage logs about one line per
// interval instead of one per dial. Its default logger writes straight to
// stderr in local time, ignoring log_level and log_format.
type redisLogger struct {
	s   *logging.Sampler
	log *slog.Logger // nil: slog.Default()
}

func (l redisLogger) Printf(ctx context.Context, format string, v ...any) {
	if ok, n := l.s.Allow(time.Now()); ok {
		log := l.log
		if log == nil {
			log = slog.Default()
		}
		log.WarnContext(ctx, "redis client", "detail", fmt.Sprintf(format, v...), "suppressed", n)
	}
}

var redisLoggerOnce sync.Once

// InstallRedisLogger replaces go-redis's stderr logger (idempotent; called
// by OpenRedisWith).
func InstallRedisLogger() {
	redisLoggerOnce.Do(func() { redis.SetLogger(redisLogger{s: &logging.Sampler{Interval: 30 * time.Second}}) })
}

// OpenRedisWith connects and pings. Errors never contain the password.
func OpenRedisWith(o RedisOptions) (*Redis, error) {
	InstallRedisLogger()
	opt, err := redisOptions(o)
	if err != nil {
		return nil, err
	}
	r := &Redis{c: redis.NewClient(opt), prefix: o.Prefix}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Ping(ctx); err != nil {
		_ = r.c.Close() // best effort: the ping error is what we report
		msg := err.Error()
		if opt.Password != "" {
			msg = strings.ReplaceAll(msg, opt.Password, "REDACTED")
		}
		return nil, fmt.Errorf("redis ping %s: %s", RedactURL(o.URL), msg)
	}
	return r, nil
}

func (r *Redis) recKey(kind Kind, id string) string {
	return r.prefix + "rec:" + string(kind) + ":" + id
}
func (r *Redis) expKey() string { return r.prefix + "exp" }
func (r *Redis) ownKey(kind Kind, owner string) string {
	return r.prefix + "own:" + string(kind) + ":" + owner
}
func member(kind Kind, id string) string { return string(kind) + ":" + id }

func (r *Redis) read(ctx context.Context, c redis.Cmdable, kind Kind, id string) (Record, error) {
	v, err := c.HMGet(ctx, r.recKey(kind, id), "d", "e", "o").Result()
	if err != nil {
		return Record{}, err
	}
	if v[0] == nil {
		return Record{}, ErrNotFound
	}
	data, ok := v[0].(string)
	if !ok {
		return Record{}, fmt.Errorf("redis: record field d has type %T", v[0])
	}
	exp, _ := strconv.ParseInt(fmt.Sprint(v[1]), 10, 64)
	rec := Record{Kind: kind, ID: id, Data: []byte(data), ExpiresAt: time.UnixMilli(exp)}
	if v[2] != nil {
		if rec.Owner, ok = v[2].(string); !ok {
			return Record{}, fmt.Errorf("redis: record field o has type %T", v[2])
		}
	}
	if !Now().Before(rec.ExpiresAt) {
		return Record{}, ErrNotFound
	}
	return rec, nil
}

func (r *Redis) write(ctx context.Context, p redis.Pipeliner, prev *Record, next Record) {
	k := r.recKey(next.Kind, next.ID)
	p.HSet(ctx, k, "d", next.Data, "e", ms(next.ExpiresAt), "o", next.Owner)
	if next.Kind == KindMeta {
		// Never expires: no TTL, and not in the expiry index Sweep reads.
		p.Persist(ctx, k)
	} else {
		p.PExpireAt(ctx, k, next.ExpiresAt.Add(redisGrace))
		p.ZAdd(ctx, r.expKey(), redis.Z{Score: float64(ms(next.ExpiresAt)), Member: member(next.Kind, next.ID)})
	}
	if prev != nil && prev.Owner != "" && prev.Owner != next.Owner {
		p.SRem(ctx, r.ownKey(next.Kind, prev.Owner), next.ID)
	}
	if next.Owner != "" {
		p.SAdd(ctx, r.ownKey(next.Kind, next.Owner), next.ID)
	}
}

func (r *Redis) remove(ctx context.Context, p redis.Pipeliner, rec Record) {
	p.Del(ctx, r.recKey(rec.Kind, rec.ID))
	p.ZRem(ctx, r.expKey(), member(rec.Kind, rec.ID))
	if rec.Owner != "" {
		p.SRem(ctx, r.ownKey(rec.Kind, rec.Owner), rec.ID)
	}
}

// watch runs fn in an optimistic WATCH/MULTI transaction, retrying on
// conflict with jittered exponential backoff for up to watchBudget (or until
// ctx ends), so hot records (e.g. a popular multi-view secret and its
// receipt) don't fail under contention.
func (r *Redis) watch(ctx context.Context, key string, fn func(tx *redis.Tx) error) error {
	deadline := time.Now().Add(watchBudget)
	backoff := 500 * time.Microsecond
	for {
		err := r.c.Watch(ctx, fn, key)
		// A transient failure before EXEC (WATCH or the reads) applied
		// nothing and is retried like a conflict; one at EXEC is
		// ErrOutcomeUnknown (see outcome) and never retried.
		if !errors.Is(err, redis.TxFailedErr) && (!transient(err) || errors.Is(err, ErrOutcomeUnknown)) {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("redis: too much contention")
		}
		sleep := time.Duration(rand.Int64N(int64(backoff))) + backoff/2 //nolint:gosec // G404: backoff jitter needs no unpredictability
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sleep):
		}
		if backoff < 50*time.Millisecond {
			backoff *= 2
		}
	}
}

var watchBudget = 5 * time.Second

// createScript inserts a record unless a live one holds its key (then 0),
// replacing an expired-but-unswept leftover: one round trip, atomic.
//
//	KEYS: rec, exp, own (unused without an owner)
//	ARGV: data, expiry ms, owner, now ms, PEXPIREAT ms, meta ("1"), exp member, id
var createScript = redis.NewScript(`
local e = tonumber(redis.call('HGET', KEYS[1], 'e'))
if e and e > tonumber(ARGV[4]) and redis.call('HEXISTS', KEYS[1], 'd') == 1 then
  return 0
end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'd', ARGV[1], 'e', ARGV[2], 'o', ARGV[3])
if ARGV[6] == '1' then
  redis.call('PERSIST', KEYS[1])
else
  redis.call('PEXPIREAT', KEYS[1], ARGV[5])
  redis.call('ZADD', KEYS[2], ARGV[2], ARGV[7])
end
if ARGV[3] ~= '' then
  redis.call('SADD', KEYS[3], ARGV[8])
end
return 1
`)

func (r *Redis) Create(ctx context.Context, rec Record) error {
	meta := "0"
	if rec.Kind == KindMeta {
		meta = "1" // never expires: no TTL, and not in the expiry index Sweep reads
	}
	n, err := createScript.Run(ctx, r.c, []string{r.recKey(rec.Kind, rec.ID), r.expKey(), r.ownKey(rec.Kind, rec.Owner)},
		rec.Data, ms(rec.ExpiresAt), rec.Owner, ms(Now()), ms(rec.ExpiresAt.Add(redisGrace)), meta, member(rec.Kind, rec.ID), rec.ID).Int()
	if err != nil {
		return outcome(err)
	}
	if n == 0 {
		return ErrExists
	}
	return nil
}

func (r *Redis) Get(ctx context.Context, kind Kind, id string) (Record, error) {
	var rec Record
	err := retryRead(ctx, func() (err error) {
		rec, err = r.read(ctx, r.c, kind, id)
		return err
	})
	return rec, err
}

// live is a cheap liveness probe (the expiry field only), so a miss never
// takes a WATCH round trip.
func (r *Redis) live(ctx context.Context, kind Kind, id string) error {
	var e string
	err := retryRead(ctx, func() (err error) {
		e, err = r.c.HGet(ctx, r.recKey(kind, id), "e").Result()
		return err
	})
	if errors.Is(err, redis.Nil) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if exp, perr := strconv.ParseInt(e, 10, 64); perr != nil || !Now().Before(time.UnixMilli(exp)) {
		return ErrNotFound
	}
	return nil
}

func (r *Redis) Update(ctx context.Context, kind Kind, id string, fn UpdateFunc) (Record, error) {
	if err := r.live(ctx, kind, id); err != nil {
		return Record{}, err
	}
	var out Record
	err := r.watch(ctx, r.recKey(kind, id), func(tx *redis.Tx) error {
		cur, err := r.read(ctx, tx, kind, id)
		if err != nil {
			return err
		}
		next, err := fn(clone(cur))
		if err != nil {
			return err
		}
		_, err = tx.TxPipelined(ctx, func(p redis.Pipeliner) error {
			if next == nil {
				r.remove(ctx, p, cur)
				out = Record{}
				return nil
			}
			n := *next
			n.Kind, n.ID = kind, id
			r.write(ctx, p, &cur, n)
			out = n
			return nil
		})
		return outcome(err)
	})
	return out, err
}

// deleteScript takes a live record (the one-time consume): it returns
// {data, expiry ms, owner} and removes the record with its index entries,
// or nil when there is no live record. One round trip, atomic.
//
//	KEYS: rec, exp
//	ARGV: now ms, exp member, owner-index key prefix, id
var deleteScript = redis.NewScript(`
local v = redis.call('HMGET', KEYS[1], 'd', 'e', 'o')
local e = tonumber(v[2])
if not v[1] or not e or e <= tonumber(ARGV[1]) then
  return false
end
redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[2], ARGV[2])
local o = v[3] or ''
if o ~= '' then
  redis.call('SREM', ARGV[3] .. o, ARGV[4])
end
return {v[1], v[2], o}
`)

func (r *Redis) Delete(ctx context.Context, kind Kind, id string) (Record, error) {
	res, err := deleteScript.Run(ctx, r.c, []string{r.recKey(kind, id), r.expKey()},
		ms(Now()), member(kind, id), r.ownKey(kind, ""), id).StringSlice()
	if errors.Is(err, redis.Nil) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, outcome(err)
	}
	if len(res) != 3 {
		return Record{}, fmt.Errorf("redis: delete returned %d fields", len(res))
	}
	exp, _ := strconv.ParseInt(res[1], 10, 64)
	return Record{Kind: kind, ID: id, Data: []byte(res[0]), ExpiresAt: time.UnixMilli(exp), Owner: res[2]}, nil
}

func (r *Redis) ListByOwner(ctx context.Context, kind Kind, owner string) ([]Record, error) {
	if owner == "" {
		return nil, nil
	}
	// SSCAN (not SMEMBERS): read at most redisOwnerScan index entries.
	var ids []string
	err := retryRead(ctx, func() error {
		ids = ids[:0]
		var cursor uint64
		for {
			keys, next, err := r.c.SScan(ctx, r.ownKey(kind, owner), cursor, "", 500).Result()
			if err != nil {
				return err
			}
			ids = append(ids, keys...)
			cursor = next
			if cursor == 0 || len(ids) >= redisOwnerScan {
				return nil
			}
		}
	})
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, id := range ids {
		var rec Record
		err := retryRead(ctx, func() (err error) {
			rec, err = r.read(ctx, r.c, kind, id)
			return err
		})
		if errors.Is(err, ErrNotFound) {
			// Gone without Sweep seeing it (e.g. evicted by Redis): drop
			// the stale index entry unless the record still exists (it
			// may just be expired and awaiting Sweep).
			if n, _ := r.c.Exists(ctx, r.recKey(kind, id)).Result(); n == 0 {
				r.c.SRem(ctx, r.ownKey(kind, owner), id)
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if rec.Owner == owner {
			out = append(out, rec)
		}
	}
	sortNewestFirst(out)
	if len(out) > ListLimit {
		out = out[:ListLimit]
	}
	return out, nil
}

// globEscape escapes s for a SCAN MATCH pattern.
func globEscape(s string) string {
	var b strings.Builder
	for _, c := range s {
		if strings.ContainsRune(`*?[]\`, c) {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// ScanKind visits every stored record of kind (expired-but-unswept ones
// included) with SCAN, one page (about 1000 keys) at a time; records that
// vanish meanwhile are skipped.
func (r *Redis) ScanKind(ctx context.Context, kind Kind, fn func(Record) error) error {
	pre := r.prefix + "rec:" + string(kind) + ":"
	match := globEscape(pre) + "*"
	var cursor uint64
	for {
		var keys []string
		var next uint64
		err := retryRead(ctx, func() (err error) {
			keys, next, err = r.c.Scan(ctx, cursor, match, 1000).Result()
			return err
		})
		if err != nil {
			return err
		}
		var cmds []*redis.SliceCmd
		if len(keys) > 0 {
			err = retryRead(ctx, func() error {
				p := r.c.Pipeline()
				cmds = cmds[:0]
				for _, k := range keys {
					cmds = append(cmds, p.HMGet(ctx, k, "d", "e", "o"))
				}
				_, perr := p.Exec(ctx)
				return perr
			})
			if err != nil {
				return err
			}
		}
		for i, c := range cmds {
			v := c.Val()
			data, ok := v[0].(string)
			if !ok {
				continue // vanished (or not a record)
			}
			exp, _ := strconv.ParseInt(fmt.Sprint(v[1]), 10, 64)
			owner, _ := v[2].(string)
			rec := Record{Kind: kind, ID: strings.TrimPrefix(keys[i], pre), Data: []byte(data), ExpiresAt: time.UnixMilli(exp), Owner: owner}
			if err := fn(rec); err != nil {
				return err
			}
		}
		cursor = next
		if cursor == 0 {
			return nil
		}
	}
}

// sweepScript atomically pops expired members and their records.
var sweepScript = redis.NewScript(`
local prefix, now, limit = ARGV[1], ARGV[2], tonumber(ARGV[3])
local members = redis.call('ZRANGEBYSCORE', prefix .. 'exp', '-inf', now, 'LIMIT', 0, limit)
local out = {}
for _, m in ipairs(members) do
  redis.call('ZREM', prefix .. 'exp', m)
  local k = prefix .. 'rec:' .. m
  local v = redis.call('HMGET', k, 'd', 'e', 'o')
  if v[1] then
    redis.call('DEL', k)
    local sep = string.find(m, ':', 1, true)
    local kind, id = string.sub(m, 1, sep - 1), string.sub(m, sep + 1)
    local owner = v[3] or ''
    if owner ~= '' then
      redis.call('SREM', prefix .. 'own:' .. kind .. ':' .. owner, id)
    end
    table.insert(out, m)
    table.insert(out, v[1])
    table.insert(out, v[2])
    table.insert(out, owner)
  end
end
return out
`)

func (r *Redis) Sweep(ctx context.Context, now time.Time, limit int) ([]Record, error) {
	res, err := sweepScript.Run(ctx, r.c, nil, r.prefix, ms(now), limit).StringSlice()
	if err != nil {
		return nil, err
	}
	var out []Record
	for i := 0; i+3 < len(res); i += 4 {
		kind, id, _ := strings.Cut(res[i], ":")
		exp, _ := strconv.ParseInt(res[i+2], 10, 64)
		out = append(out, Record{Kind: Kind(kind), ID: id, Data: []byte(res[i+1]), ExpiresAt: time.UnixMilli(exp), Owner: res[i+3]})
	}
	return out, nil
}

// CountByOwner counts the owner index (it may briefly include records that
// expired and await Sweep).
func (r *Redis) CountByOwner(ctx context.Context, kind Kind, owner string) (int, error) {
	if owner == "" {
		return 0, nil
	}
	var n int64
	err := retryRead(ctx, func() (err error) {
		n, err = r.c.SCard(ctx, r.ownKey(kind, owner)).Result()
		return err
	})
	return int(n), err
}

func (r *Redis) Ping(ctx context.Context) error {
	return retryRead(ctx, func() error { return r.c.Ping(ctx).Err() })
}
func (r *Redis) Close() error { return r.c.Close() }
