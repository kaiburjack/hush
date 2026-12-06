package server

import (
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

// ---- bounded per-client token buckets ----

// ipLimiter holds one token bucket per key, at most max of them: at the cap
// the least recently seen key (per shard) is forgotten (it starts again
// with a full bucket, which only ever favours the oldest-idle client).
// Large limiters are split into shards, each with its own lock and LRU, so
// a flood from many addresses doesn't serialise every request on one
// mutex; an evicted bucket is reused, so a key flood at the cap allocates
// nothing.
type ipLimiter struct {
	r      float64 // tokens per second
	burst  float64
	shards []limShard
}

type limShard struct {
	mu         sync.Mutex
	m          map[string]*bucket
	head, tail *bucket // LRU: head = most recently seen
	max        int     // 0 = unbounded
	_          [40]byte
}

// bucket is a token bucket with the semantics of rate.Limiter (refilled at
// r per second up to burst; one token per request).
type bucket struct {
	key        string
	tokens     float64
	last       int64 // unix nanoseconds of the last refill
	prev, next *bucket
}

// limShards is the shard count of limiters tracking at least limShardMin
// keys (smaller ones keep one exact LRU).
const (
	limShards   = 64
	limShardMin = 4096
)

func newIPLimiter(r rate.Limit, burst, max int) *ipLimiter {
	n := 1
	if max <= 0 || max >= limShardMin {
		n = limShards
	}
	l := &ipLimiter{r: float64(r), burst: float64(burst), shards: make([]limShard, n)}
	per := 0
	if max > 0 {
		per = (max + n - 1) / n
	}
	for i := range l.shards {
		l.shards[i].m = map[string]*bucket{}
		l.shards[i].max = per
	}
	return l
}

func (l *ipLimiter) shard(key string) *limShard {
	if len(l.shards) == 1 {
		return &l.shards[0]
	}
	h := uint32(2166136261) // FNV-1a
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return &l.shards[h%uint32(len(l.shards))] //nolint:gosec // G115: len(l.shards) is limShards (64)
}

func (sh *limShard) unlink(b *bucket) {
	if b.prev != nil {
		b.prev.next = b.next
	} else {
		sh.head = b.next
	}
	if b.next != nil {
		b.next.prev = b.prev
	} else {
		sh.tail = b.prev
	}
	b.prev, b.next = nil, nil
}

func (sh *limShard) pushFront(b *bucket) {
	b.next = sh.head
	if sh.head != nil {
		sh.head.prev = b
	}
	sh.head = b
	if sh.tail == nil {
		sh.tail = b
	}
}

// allowAt takes a token for key. When refused, wait is how long until one
// is available.
func (l *ipLimiter) allowAt(key string, now time.Time) (ok bool, wait time.Duration) {
	t := now.UnixNano()
	sh := l.shard(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	b := sh.m[key]
	switch {
	case b != nil:
		if sh.head != b {
			sh.unlink(b)
			sh.pushFront(b)
		}
	default:
		if sh.max > 0 && len(sh.m) >= sh.max {
			b = sh.tail // reuse the evicted bucket
			sh.unlink(b)
			delete(sh.m, b.key)
		} else {
			b = &bucket{}
		}
		b.key, b.tokens, b.last = key, l.burst, t
		sh.m[key] = b
		sh.pushFront(b)
	}
	// As rate.Limiter: refill from the last grant, and change nothing on
	// a refusal.
	tokens := b.tokens
	if el := t - b.last; el > 0 {
		tokens = min(l.burst, tokens+time.Duration(el).Seconds()*l.r)
	}
	tokens--
	// wait: until the deficit is refilled (truncated to ns, as rate.Limiter)
	switch {
	case tokens >= 0:
	case l.r <= 0:
		wait = rate.InfDuration
	default:
		wait = time.Duration(-tokens / l.r * float64(time.Second))
	}
	if wait <= 0 {
		b.tokens, b.last = tokens, max(t, b.last)
		return true, 0
	}
	return false, wait
}

func (l *ipLimiter) allow(key string) bool {
	ok, _ := l.allowAt(key, time.Now())
	return ok
}

func (l *ipLimiter) size() int {
	n := 0
	for i := range l.shards {
		sh := &l.shards[i]
		sh.mu.Lock()
		n += len(sh.m)
		sh.mu.Unlock()
	}
	return n
}

// has reports whether key is tracked (tests).
func (l *ipLimiter) has(key string) bool {
	sh := l.shard(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sh.m[key] != nil
}

// clientLimiter combines a per-client bucket (IPv4 address or IPv6 /64)
// with a shared bucket per network prefix (IPv6 /48 always, IPv4 /24 only
// when enabled), so an attacker holding a large prefix gets at most
// `multiplier` clients' worth of budget, not one per /64.
type clientLimiter struct {
	per, prefix *ipLimiter
	v4agg       bool
}

func newClientLimiter(perMinute float64, burst int, rl config.RateLimit) *clientLimiter {
	r := rate.Limit(perMinute / 60)
	mult := max(rl.PrefixMultiplier, 1)
	return &clientLimiter{
		per:    newIPLimiter(r, burst, rl.MaxTrackedClients),
		prefix: newIPLimiter(r*rate.Limit(mult), burst*mult, rl.MaxTrackedClients),
		v4agg:  rl.AggregateIPv4,
	}
}

func (c *clientLimiter) allowAt(ip string, now time.Time) (bool, time.Duration) {
	if pk := prefixKey(ip, c.v4agg); pk != "" {
		if ok, wait := c.prefix.allowAt(pk, now); !ok {
			return false, wait
		}
	}
	return c.per.allowAt(limitKey(ip), now)
}

func (c *clientLimiter) allow(ip string) (bool, time.Duration) { return c.allowAt(ip, time.Now()) }

// prefixKey is the aggregate key: IPv6 /48, or IPv4 /24 when v4 is set.
func prefixKey(ip string, v4 bool) string {
	p := net.ParseIP(ip)
	switch {
	case p == nil:
		return ""
	case p.To4() != nil:
		if !v4 {
			return ""
		}
		return p.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return p.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

func (s *Server) setupLimiters() {
	rl := s.cfg.RateLimit
	maxTracked := rl.MaxTrackedClients
	if maxTracked <= 0 {
		maxTracked = 100_000
	}
	s.auditLimit = newAuditLimiter(auditDeniedPerSec, auditDeniedBurst, maxTracked)
	if n := s.cfg.Limits.MaxConcurrentTransfersPerIP; n > 0 {
		s.transfers = newTransferSlots(n)
	}
	if !rl.Enabled {
		return
	}
	s.limiter = newClientLimiter(rl.PerMinute, rl.Burst, rl)
	s.reqLimiter = newClientLimiter(rl.RequestsPerMinute, rl.RequestsBurst, rl)
	s.tokenLimit = map[string]*ipLimiter{}
	toks, _ := config.ParseAPITokens(s.cfg.Auth.APITokens)
	for _, t := range toks {
		per, burst := rl.PerMinute, rl.Burst
		if o, ok := rl.Tokens[t.Name]; ok {
			per, burst = o.PerMinute, o.Burst
		}
		s.tokenLimit[t.Name] = newIPLimiter(rate.Limit(per/60), burst, 1)
	}
}

// tokenRateLimit gives every API token its own budget (independent of the
// client address): a token behind NAT doesn't compete with everyone, and a
// leaked token is throttled on its own. A refusal is audited with the token
// name.
func (s *Server) tokenRateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.tokenLimit != nil {
			if c := s.auth.Caller(r); c != nil && c.Service {
				if lim := s.tokenLimit[c.Name]; lim != nil {
					if ok, wait := lim.allowAt(c.Name, time.Now()); !ok {
						s.emit(r, events.Event{Type: events.AccessDenied, Actor: c.ID,
							Details: map[string]any{"reason": "token_rate_limited", "token": c.Name, "path": r.URL.Path}})
						tooMany(w, wait)
						return
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---- audit flood control ----

// Denial events (access.denied, auth.login_denied) are cheap to trigger, so
// each client may log at most this many; the rest are counted and reported
// as one audit.suppressed event per client per minute.
const (
	auditDeniedPerSec = 1
	auditDeniedBurst  = 60
)

type auditLimiter struct {
	lim       *ipLimiter
	mu        sync.Mutex
	m         map[string]*suppressed
	max       int
	overflow  int // drops from clients beyond max or the global budget (reported under key "*")
	lastFlush time.Time
	// pending mirrors len(m) > 0 || overflow > 0, so flush (called on
	// every emit) skips the lock when nothing is waiting.
	pending atomic.Bool
	// global caps denial events from all clients together: a flood from
	// many addresses must not become an unbounded audit log either.
	global *rate.Limiter
}

// auditDeniedGlobalPerSec / Burst cap denial events from all clients
// together; the rest are counted as audit.suppressed under "*".
const (
	auditDeniedGlobalPerSec = 200
	auditDeniedGlobalBurst  = 2000
)

type suppressed struct {
	n     int
	since time.Time // first drop not yet reported
}

func newAuditLimiter(perSec float64, burst, max int) *auditLimiter {
	return &auditLimiter{lim: newIPLimiter(rate.Limit(perSec), burst, max), m: map[string]*suppressed{}, max: max,
		global: rate.NewLimiter(auditDeniedGlobalPerSec, auditDeniedGlobalBurst)}
}

// allow reports whether a denial event from key may be logged. Dropped
// events are counted; report is called (at most once per key per minute)
// with the count when a minute has passed since the first unreported drop.
func (a *auditLimiter) allow(key string, now time.Time, report func(key string, n int)) bool {
	if !a.lim.allow(key) {
		return a.drop(key, now, report)
	}
	if !a.global.AllowN(now, 1) {
		a.mu.Lock()
		a.overflow++
		a.pending.Store(true)
		a.mu.Unlock()
		return false
	}
	return true
}

// drop counts a denial event refused by key's own budget.
func (a *auditLimiter) drop(key string, now time.Time, report func(key string, n int)) bool {
	a.mu.Lock()
	sp := a.m[key]
	if sp == nil {
		if len(a.m) >= a.max { // bounded: count anonymously
			a.overflow++
			a.pending.Store(true)
			a.mu.Unlock()
			return false
		}
		sp = &suppressed{since: now}
		a.m[key] = sp
		a.pending.Store(true)
	}
	sp.n++
	var n int
	if now.Sub(sp.since) >= time.Minute {
		n = sp.n
		delete(a.m, key)
	}
	a.mu.Unlock()
	if n > 0 {
		report(key, n)
	}
	return false
}

// flush reports counts whose minute has passed (called on every emit, at
// most once a second, so a burst that stopped is still reported once there
// is any other activity).
func (a *auditLimiter) flush(now time.Time, report func(key string, n int)) {
	if !a.pending.Load() {
		return
	}
	a.mu.Lock()
	if (len(a.m) == 0 && a.overflow == 0) || now.Sub(a.lastFlush) < time.Second {
		a.pending.Store(len(a.m) > 0 || a.overflow > 0)
		a.mu.Unlock()
		return
	}
	a.lastFlush = now
	var due map[string]int
	for k, sp := range a.m {
		if now.Sub(sp.since) >= time.Minute {
			if due == nil {
				due = map[string]int{}
			}
			due[k] = sp.n
			delete(a.m, k)
		}
	}
	if a.overflow > 0 {
		if due == nil {
			due = map[string]int{}
		}
		due["*"], a.overflow = a.overflow, 0
	}
	a.pending.Store(len(a.m) > 0)
	a.mu.Unlock()
	for k, n := range due {
		report(k, n)
	}
}

// ---- concurrent transfers ----

// transferSlots caps simultaneous uploads+downloads per client key.
type transferSlots struct {
	mu  sync.Mutex
	max int
	n   map[string]int
}

func newTransferSlots(max int) *transferSlots { return &transferSlots{max: max, n: map[string]int{}} }

// acquire takes a slot for key; release must be called when it succeeds.
func (t *transferSlots) acquire(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n[key] >= t.max {
		return false
	}
	t.n[key]++
	return true
}

func (t *transferSlots) release(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n[key] <= 1 {
		delete(t.n, key) // the map only holds clients with transfers in flight
		return
	}
	t.n[key]--
}

// takeTransfer claims one of the client's concurrent-transfer slots
// (limits.max_concurrent_transfers_per_ip), answering 429 when none is free.
func (s *Server) takeTransfer(w http.ResponseWriter, r *http.Request) bool {
	if s.transfers == nil {
		return true
	}
	if !s.transfers.acquire(limitKey(s.clientIP(r))) {
		tooMany(w, 5*time.Second)
		return false
	}
	return true
}

func (s *Server) releaseTransfer(r *http.Request) {
	if s.transfers != nil {
		s.transfers.release(limitKey(s.clientIP(r)))
	}
}
