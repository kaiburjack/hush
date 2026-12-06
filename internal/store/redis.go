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

// Redis is a Store backed by a standalone Redis or Valkey, or by a
// primary that Redis/Valkey Sentinel finds (database.url with master_name).
// Redis Cluster is not supported.
//
// Layout (P = prefix):
//
//	P rec:{kind}:{id}        hash {d: data, e: expiry unix ms, o: owner}; PEXPIREAT expiry+grace
//	                         (KindMeta records: no TTL and not in P exp)
//	P exp                    zset member "{kind}:{id}" score expiry ms (drives Sweep)
//	P own:{kind}:{owner}     set of ids
//	P scan:{kind}:epoch      the last snapshot scan's number (ScanSnapshot)
//	P scan:{kind}:active     the running scan's number, with a lease TTL
//	P scan:{kind}:gone       list of (id, data, expiry, owner): records removed
//	                         during a scan before it reached them
//
// A record hash also has c (the number of the scan that counted it, or
// during which it was created) once a snapshot scan has run.
type Redis struct {
	c      *redis.Client
	prefix string
	// scanBatch bounds the records one scanPageScript call marks (tests
	// lower it).
	scanBatch int
	// scanKeys runs one SCAN step of ScanSnapshot (nil: the real SCAN;
	// tests replace it to simulate a large keyspace).
	scanKeys func(ctx context.Context, cursor uint64, match string) ([]string, uint64, error)
}

// redisGrace is a safety net only: Sweep normally removes expired records
// (and reports them for audit/webhooks) within seconds. The native TTL makes
// sure expired ciphertext doesn't linger forever if no Hush instance runs
// for a long time. It must be long enough that a normal outage never lets
// Redis drop a record before Sweep has reported it.
const redisGrace = 7 * 24 * time.Hour

// RedisOptions configures OpenRedisWith.
type RedisOptions struct {
	// URL: redis:// or rediss://. With a master_name query parameter the
	// host (and each addr parameter) is a Sentinel; see SentinelURL.
	URL      string
	Username string // overrides the URL's user (Sentinel: its username parameter) when set
	Password string // overrides the URL's password (Sentinel: its password parameter) when set
	// SentinelUsername/SentinelPassword override the URL's userinfo, which
	// authenticates against the Sentinels (Sentinel mode only).
	SentinelUsername string
	SentinelPassword string
	Prefix           string
	// ConnMaxIdleTime closes pooled connections idle this long (keep it
	// below the server's "timeout"); 0 = go-redis default.
	ConnMaxIdleTime time.Duration
}

func OpenRedis(url, prefix string) (*Redis, error) {
	return OpenRedisWith(RedisOptions{URL: url, Prefix: prefix})
}

// errBadRedisURL never echoes the URL, which may contain a password.
var errBadRedisURL = errors.New("invalid redis URL (value not shown: it may contain credentials)")

// SentinelURL reports whether a redis URL names a Sentinel-managed primary
// (a non-empty master_name query parameter, Yopass's syntax).
func SentinelURL(u *neturl.URL) bool { return u.Query().Get("master_name") != "" }

// RefusedSentinelOptions are go-redis failover options Hush refuses: they
// send commands to replicas, but Hush writes on every request (a one-time
// read deletes the secret), so it must always talk to the primary.
var RefusedSentinelOptions = []string{"replica_only", "route_by_latency", "route_randomly", "use_disconnected_replicas"}

// redisOptions parses o into go-redis options. Credentials are applied to
// the parsed options rather than spliced into the URL text, so no escaping
// can go wrong, and errors never include the URL.
func redisOptions(o RedisOptions) (*redis.Options, error) {
	u, err := neturl.Parse(o.URL)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Host == "" {
		return nil, errBadRedisURL
	}
	if SentinelURL(u) {
		return nil, errors.New("redis URL has master_name: use the Sentinel client")
	}
	if o.SentinelUsername != "" || o.SentinelPassword != "" {
		return nil, errors.New("Sentinel credentials are set but the redis URL has no master_name")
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

// failoverOptions parses a Sentinel URL (master_name set) into go-redis
// failover options: the URL's host and every addr parameter are Sentinels,
// its userinfo authenticates against them, and the username/password
// parameters (or o.Username/o.Password) against the primary. Errors never
// include the URL or a password.
func failoverOptions(o RedisOptions) (*redis.FailoverOptions, error) {
	u, err := neturl.Parse(o.URL)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Host == "" || !SentinelURL(u) {
		return nil, errBadRedisURL
	}
	q := u.Query()
	for _, k := range RefusedSentinelOptions {
		if q.Has(k) {
			return nil, fmt.Errorf("redis URL option %s is not supported: Hush writes on every request and must always use the primary", k)
		}
	}
	opt, err := redis.ParseFailoverURL(o.URL)
	if err != nil {
		// go-redis names options and addresses, never their values except
		// numbers; scrub the passwords anyway.
		return nil, fmt.Errorf("invalid Sentinel redis URL: %s", scrub(err.Error(), urlSecrets(u)...))
	}
	if o.Username != "" {
		opt.Username = o.Username
	}
	if o.Password != "" {
		opt.Password = o.Password
	}
	if o.SentinelUsername != "" {
		opt.SentinelUsername = o.SentinelUsername
	}
	if o.SentinelPassword != "" {
		opt.SentinelPassword = o.SentinelPassword
	}
	if o.ConnMaxIdleTime > 0 {
		opt.ConnMaxIdleTime = o.ConnMaxIdleTime
	}
	// The same explicit settings as a standalone client (see redisOptions);
	// they also apply to the connections to the Sentinels.
	opt.MaxRetries = -1
	opt.DialTimeout = 5 * time.Second
	opt.ReadTimeout = 3 * time.Second
	opt.WriteTimeout = 3 * time.Second
	opt.PoolTimeout = 4 * time.Second
	opt.ContextTimeoutEnabled = true
	return opt, nil
}

// urlSecrets returns the passwords in a redis URL: the userinfo password
// and every query parameter whose name contains "password".
func urlSecrets(u *neturl.URL) []string {
	var out []string
	if u.User != nil {
		if p, ok := u.User.Password(); ok {
			out = append(out, p)
		}
	}
	for k, vs := range u.Query() {
		if strings.Contains(strings.ToLower(k), "password") {
			out = append(out, vs...)
		}
	}
	return out
}

// scrub replaces every non-empty secret in msg.
func scrub(msg string, secrets ...string) string {
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "REDACTED")
		}
	}
	return msg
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

// rejected reports an error reply that refused a command without running
// it, so retrying it cannot apply it twice: READONLY (a primary demoted by a
// Sentinel failover; go-redis then drops that connection and the next one
// asks Sentinel for the new primary, also for a Lua script whose write was
// refused), MASTERDOWN, LOADING, and EXECABORT (a transaction discarded
// before anything in it ran).
func rejected(err error) bool {
	return err != nil && (redis.IsReadOnlyError(err) || redis.IsMasterDownError(err) ||
		redis.IsLoadingError(err) || redis.IsExecAbortError(err))
}

// readRetries bounds retries of idempotent reads (and of rejected writes).
const readRetries = 2

// retryRead runs an idempotent read, retrying transient failures and
// rejections up to readRetries times with full-jitter backoff (10 ms ..
// 200 ms), bounded by ctx.
func retryRead(ctx context.Context, fn func() error) error {
	return retryWhile(ctx, func(err error) bool { return transient(err) || rejected(err) }, fn)
}

// retryRejected runs a mutation, retrying only when the server refused it
// without running it (rejected): never after a transient failure, whose
// effect is unknown.
func retryRejected(ctx context.Context, fn func() error) error {
	return retryWhile(ctx, rejected, fn)
}

func retryWhile(ctx context.Context, retry func(error) bool, fn func() error) error {
	err := fn()
	for i := 0; i < readRetries && retry(err) && ctx.Err() == nil; i++ {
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

// RedactURL returns s with its userinfo and every query parameter whose
// name contains "password" (a Sentinel URL's primary password) replaced,
// for logs and errors.
func RedactURL(s string) string {
	u, err := neturl.Parse(s)
	if err != nil {
		return "(unparsable URL)"
	}
	if u.User != nil {
		u.User = neturl.User("REDACTED")
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			if strings.Contains(strings.ToLower(k), "password") {
				q[k] = []string{"REDACTED"}
			}
		}
		u.RawQuery = q.Encode()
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

// OpenRedisWith connects and pings. A URL with master_name connects to the
// primary that the Sentinels name, and follows failovers. Errors never
// contain a password.
func OpenRedisWith(o RedisOptions) (*Redis, error) {
	InstallRedisLogger()
	u, err := neturl.Parse(o.URL)
	if err != nil {
		return nil, errBadRedisURL
	}
	secrets := append(urlSecrets(u), o.Password, o.SentinelPassword)
	var c *redis.Client
	if SentinelURL(u) {
		opt, ferr := failoverOptions(o)
		if ferr != nil {
			return nil, ferr
		}
		c = redis.NewFailoverClient(opt)
	} else {
		opt, rerr := redisOptions(o)
		if rerr != nil {
			return nil, rerr
		}
		c = redis.NewClient(opt)
	}
	r := &Redis{c: c, prefix: o.Prefix, scanBatch: 1000}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Ping(ctx); err != nil {
		_ = r.c.Close() // best effort: the ping error is what we report
		return nil, fmt.Errorf("redis ping %s: %s", RedactURL(o.URL), scrub(err.Error(), secrets...))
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
func (r *Redis) scanKey(kind Kind, name string) string {
	return r.prefix + "scan:" + string(kind) + ":" + name
}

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
		// A rejection (READONLY after a failover, EXECABORT) ran nothing
		// and is retried too.
		if !errors.Is(err, redis.TxFailedErr) && !rejected(err) && (!transient(err) || errors.Is(err, ErrOutcomeUnknown)) {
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

// goneTTLLua is the Lua that follows every RPUSH to a scan's gone list (a
// removed record's data, ciphertext included, handed to a running snapshot
// scan): the list expires with the scan's lease (plus a second, so that it
// never expires before the lease while a page can still read it). A scan
// that stops without ending (a crashed instance) so leaves nothing behind
// once its lease runs out, instead of keeping burned or swept ciphertext
// until the next scan of that kind starts.
func goneTTLLua(active, gone string) string {
	return `local lease = redis.call('PTTL', ` + active + `)
if lease > 0 then
  redis.call('PEXPIRE', ` + gone + `, lease + 1000)
end`
}

// createScript inserts a record unless a live one holds its key (then 0),
// replacing an expired-but-unswept leftover: one round trip, atomic.
// During a snapshot scan of its kind the new record is marked as created
// during it (c), and a replaced leftover the scan has not reached yet is
// handed to it (gone).
//
//	KEYS: rec, exp, own (unused without an owner), scan active, scan gone
//	ARGV: data, expiry ms, owner, now ms, PEXPIREAT ms, meta ("1"), exp member, id
var createScript = redis.NewScript(`
local v = redis.call('HMGET', KEYS[1], 'd', 'e', 'o', 'c')
local e = tonumber(v[2])
if e and e > tonumber(ARGV[4]) and v[1] then
  return 0
end
local a = redis.call('GET', KEYS[4])
if a and v[1] and v[4] ~= a then
  redis.call('RPUSH', KEYS[5], ARGV[8], v[1], v[2] or '', v[3] or '')
` + goneTTLLua(`KEYS[4]`, `KEYS[5]`) + `
end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'd', ARGV[1], 'e', ARGV[2], 'o', ARGV[3])
if a then
  redis.call('HSET', KEYS[1], 'c', a)
end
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
	var n int
	err := retryRejected(ctx, func() (err error) {
		n, err = createScript.Run(ctx, r.c, []string{r.recKey(rec.Kind, rec.ID), r.expKey(), r.ownKey(rec.Kind, rec.Owner),
			r.scanKey(rec.Kind, "active"), r.scanKey(rec.Kind, "gone")},
			rec.Data, ms(rec.ExpiresAt), rec.Owner, ms(Now()), ms(rec.ExpiresAt.Add(redisGrace)), meta, member(rec.Kind, rec.ID), rec.ID).Int()
		return err
	})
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
				// The record is unchanged since the read (WATCH), so it is
				// live: now 0 skips deleteScript's expiry check.
				deleteScript.Eval(ctx, p, r.deleteKeys(kind, id), 0, member(kind, id), r.ownKey(kind, ""), id)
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
// or nil when there is no live record. One round trip, atomic. During a
// snapshot scan of its kind, a record the scan has not reached yet is
// handed to it (gone).
//
//	KEYS: rec, exp, scan active, scan gone
//	ARGV: now ms, exp member, owner-index key prefix, id
var deleteScript = redis.NewScript(`
local v = redis.call('HMGET', KEYS[1], 'd', 'e', 'o', 'c')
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
local a = redis.call('GET', KEYS[3])
if a and v[4] ~= a then
  redis.call('RPUSH', KEYS[4], ARGV[4], v[1], v[2], o)
` + goneTTLLua(`KEYS[3]`, `KEYS[4]`) + `
end
return {v[1], v[2], o}
`)

func (r *Redis) deleteKeys(kind Kind, id string) []string {
	return []string{r.recKey(kind, id), r.expKey(), r.scanKey(kind, "active"), r.scanKey(kind, "gone")}
}

func (r *Redis) Delete(ctx context.Context, kind Kind, id string) (Record, error) {
	var res []string
	err := retryRejected(ctx, func() (err error) {
		res, err = deleteScript.Run(ctx, r.c, r.deleteKeys(kind, id),
			ms(Now()), member(kind, id), r.ownKey(kind, ""), id).StringSlice()
		return err
	})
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

// redisScanLease is how long a snapshot scan holds P scan:{kind}:active
// without progress; every page renews it. A scan that stops (a crashed
// instance) blocks the next one at most this long.
const redisScanLease = time.Minute

// scanStartScript starts a snapshot scan (T): unless one is running, it
// takes the next scan number and the lease, clears what an abandoned scan
// left, and reads the reference record. Returns nil when busy, else
// {number} or {number, data, expiry ms, owner}.
//
//	KEYS: scan epoch, scan active, scan gone, reference record
//	ARGV: lease ms
var scanStartScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[2]) == 1 then
  return false
end
local n = tostring(redis.call('INCR', KEYS[1]))
redis.call('SET', KEYS[2], n, 'PX', ARGV[1])
redis.call('DEL', KEYS[3])
local v = redis.call('HMGET', KEYS[4], 'd', 'e', 'o')
if not v[1] then
  return {n}
end
return {n, v[1], v[2] or '', v[3] or ''}
`)

// scanPageScript marks the given records counted by scan ARGV[1] and
// returns those it had not counted yet (each record once, also when SCAN
// returns it again, and none created during the scan), then hands over and
// clears the records removed during the scan before it reached them, and
// renews the lease (final: ends the scan). Returns a flat list of (id,
// data, expiry ms, owner); an error if the lease was lost.
//
//	KEYS: scan active, scan gone, record keys...
//	ARGV: scan number, lease ms, final ("1"), record key prefix
var scanPageScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) ~= ARGV[1] then
  return redis.error_reply('ERR snapshot scan lease lost')
end
local out = {}
for i = 3, #KEYS do
  local v = redis.call('HMGET', KEYS[i], 'd', 'e', 'o', 'c')
  if v[1] and v[4] ~= ARGV[1] then
    redis.call('HSET', KEYS[i], 'c', ARGV[1])
    table.insert(out, string.sub(KEYS[i], #ARGV[4] + 1))
    table.insert(out, v[1])
    table.insert(out, v[2] or '')
    table.insert(out, v[3] or '')
  end
end
for _, x in ipairs(redis.call('LRANGE', KEYS[2], 0, -1)) do
  table.insert(out, x)
end
redis.call('DEL', KEYS[2])
if ARGV[3] == '1' then
  redis.call('DEL', KEYS[1])
else
  redis.call('PEXPIRE', KEYS[1], ARGV[2])
end
return out
`)

// ScanSnapshot visits every record of kind as of the instant the scan
// starts (T), without blocking Redis: SCAN, with each page's records marked
// counted (c) by a script. Records created during the scan are marked by
// their create and skipped; a record removed before the scan reached it
// (delete, sweep, an Update to nil, a create replacing an expired
// leftover) is handed to the scan in P scan:{kind}:gone by its removal,
// with its data, and that list is emptied with every page (so the
// ciphertext of a burned secret stays there one page at most) and expires
// with the lease (so an abandoned scan leaves nothing behind). Every SCAN
// step runs a page, also when it found no records of kind, so a scan
// through a large keyspace renews its lease as long as it makes progress.
// Records
// that expire through Redis's own TTL (expiry plus redisGrace) are not
// seen. One scan per kind runs at a time (ErrScanBusy); a page that finds
// its lease lost fails the scan.
func (r *Redis) ScanSnapshot(ctx context.Context, refKind Kind, refID string, kind Kind, fn func(Record) error) (ref Record, found bool, err error) {
	active, gone := r.scanKey(kind, "active"), r.scanKey(kind, "gone")
	var res []string
	err = retryRejected(ctx, func() (err error) {
		res, err = scanStartScript.Run(ctx, r.c, []string{r.scanKey(kind, "epoch"), active, gone, r.recKey(refKind, refID)},
			redisScanLease.Milliseconds()).StringSlice()
		return err
	})
	if errors.Is(err, redis.Nil) {
		return Record{}, false, ErrScanBusy
	}
	if err != nil {
		return Record{}, false, oom(err)
	}
	if len(res) != 1 && len(res) != 4 {
		return Record{}, false, fmt.Errorf("redis: scan start returned %d fields", len(res))
	}
	epoch := res[0]
	if len(res) == 4 {
		exp, _ := strconv.ParseInt(res[2], 10, 64)
		ref = Record{Kind: refKind, ID: refID, Data: []byte(res[1]), ExpiresAt: time.UnixMilli(exp), Owner: res[3]}
		found = Now().Before(ref.ExpiresAt)
		if !found {
			ref = Record{}
		}
	}
	ended := false
	defer func() {
		if !ended { // stop marking creates and handing over removals now, not at the lease's end
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = scanPageScript.Run(cctx, r.c, []string{active, gone}, epoch, redisScanLease.Milliseconds(), "1", "").Err()
		}
	}()
	pre := r.prefix + "rec:" + string(kind) + ":"
	page := func(keys []string, final bool) error {
		last := "0"
		if final {
			last = "1"
		}
		var out []string
		err := retryRejected(ctx, func() (err error) {
			out, err = scanPageScript.Run(ctx, r.c, append([]string{active, gone}, keys...),
				epoch, redisScanLease.Milliseconds(), last, pre).StringSlice()
			return err
		})
		if err != nil {
			return fmt.Errorf("redis: snapshot scan: %w", err)
		}
		ended = final
		for i := 0; i+3 < len(out); i += 4 {
			exp, _ := strconv.ParseInt(out[i+2], 10, 64)
			if err := fn(Record{Kind: kind, ID: out[i], Data: []byte(out[i+1]), ExpiresAt: time.UnixMilli(exp), Owner: out[i+3]}); err != nil {
				return err
			}
		}
		return nil
	}
	match := globEscape(pre) + "*"
	scan := r.scanKeys
	if scan == nil {
		scan = func(ctx context.Context, cursor uint64, match string) ([]string, uint64, error) {
			return r.c.Scan(ctx, cursor, match, 1000).Result()
		}
	}
	var cursor uint64
	for {
		var keys []string
		var next uint64
		err := retryRead(ctx, func() (err error) {
			keys, next, err = scan(ctx, cursor, match)
			return err
		})
		if err != nil {
			return Record{}, false, err
		}
		// At least one page per SCAN step: it renews the lease (and hands
		// over removals) also when this step found no records of kind.
		for first := true; first || len(keys) > 0; first = false {
			n := min(len(keys), r.scanBatch)
			if err := page(keys[:n], false); err != nil {
				return Record{}, false, err
			}
			keys = keys[n:]
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
	if err := page(nil, true); err != nil {
		return Record{}, false, err
	}
	return ref, found, nil
}

// sweepScript atomically pops expired members and their records (handing
// those a running snapshot scan has not reached yet to it, as deleteScript).
var sweepScript = redis.NewScript(`
local prefix, now, limit = ARGV[1], ARGV[2], tonumber(ARGV[3])
local members = redis.call('ZRANGEBYSCORE', prefix .. 'exp', '-inf', now, 'LIMIT', 0, limit)
local out = {}
for _, m in ipairs(members) do
  redis.call('ZREM', prefix .. 'exp', m)
  local k = prefix .. 'rec:' .. m
  local v = redis.call('HMGET', k, 'd', 'e', 'o', 'c')
  if v[1] then
    redis.call('DEL', k)
    local sep = string.find(m, ':', 1, true)
    local kind, id = string.sub(m, 1, sep - 1), string.sub(m, sep + 1)
    local owner = v[3] or ''
    if owner ~= '' then
      redis.call('SREM', prefix .. 'own:' .. kind .. ':' .. owner, id)
    end
    local active, gone = prefix .. 'scan:' .. kind .. ':active', prefix .. 'scan:' .. kind .. ':gone'
    local a = redis.call('GET', active)
    if a and v[4] ~= a then
      redis.call('RPUSH', gone, id, v[1], v[2] or '', owner)
` + goneTTLLua(`active`, `gone`) + `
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
	var res []string
	err := retryRejected(ctx, func() (err error) {
		res, err = sweepScript.Run(ctx, r.c, nil, r.prefix, ms(now), limit).StringSlice()
		return err
	})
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
