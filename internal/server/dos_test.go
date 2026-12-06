package server

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

// ---- sharded limiter ----

// The hand-rolled buckets behave like rate.Limiter (allow/refuse and the
// Retry-After wait), sharded or not.
func TestLimiterMatchesRateLimiter(t *testing.T) {
	t.Parallel()

	for _, max := range []int{3, 100_000} { // one exact LRU / 64 shards
		r, burst := rate.Limit(0.5), 4
		l := newIPLimiter(r, burst, max)
		ref := map[string]*rate.Limiter{}
		rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: deterministic test sequence
		now := time.Unix(1_700_000_000, 0)
		for i := range 5000 {
			now = now.Add(time.Duration(rng.IntN(800)) * time.Millisecond)
			key := "k" + strconv.Itoa(rng.IntN(3)) // within max: nothing evicted
			rl := ref[key]
			if rl == nil {
				rl = rate.NewLimiter(r, burst)
				ref[key] = rl
			}
			want := rl.AllowN(now, 1)
			got, wait := l.allowAt(key, now)
			if got != want {
				t.Fatalf("max %d step %d key %s: allow %v, rate.Limiter %v", max, i, key, got, want)
			}
			if !got {
				res := rl.ReserveN(now, 1)
				ref := res.DelayFrom(now)
				res.CancelAt(now)
				if d := wait - ref; d < -time.Millisecond || d > time.Millisecond {
					t.Fatalf("step %d: wait %v, rate.Limiter %v", i, wait, ref)
				}
			}
		}
	}
}

// A sharded limiter stays bounded under a key flood, evicts the least
// recently seen keys of a shard (recent ones keep their state), spreads
// keys over the shards, and is safe for concurrent use.
func TestShardedLimiterBoundsAndLRU(t *testing.T) {
	t.Parallel()

	const max = 8192
	l := newIPLimiter(1, 1, max)
	if len(l.shards) != limShards {
		t.Fatalf("%d shards", len(l.shards))
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 20_000 {
				l.allow("flood-" + strconv.Itoa(g) + "-" + strconv.Itoa(i))
			}
		})
	}
	wg.Wait()
	if n := l.size(); n > max || n < max-limShards*8 {
		t.Fatalf("size %d after the flood, cap %d", n, max)
	}
	for i := range l.shards {
		if n := len(l.shards[i].m); n == 0 || n > l.shards[i].max {
			t.Fatalf("shard %d holds %d keys (max %d)", i, n, l.shards[i].max)
		}
	}
	// A client seen recently keeps its (exhausted) bucket through a flood
	// smaller than its shard's share.
	l.allow("victim")
	if l.allow("victim") {
		t.Fatal("burst of 1 not honoured")
	}
	for i := range max / limShards / 4 {
		l.allow("x" + strconv.Itoa(i))
	}
	if !l.has("victim") || l.allow("victim") {
		t.Fatal("a recently seen client was reset by a small flood")
	}
}

func BenchmarkShardedLimiterParallel(b *testing.B) {
	l := newIPLimiter(10, 10, 100_000)
	b.RunParallel(func(pb *testing.PB) {
		i := rand.Uint64() //nolint:gosec // G404: benchmark keys
		for pb.Next() {
			i++
			l.allow(strconv.FormatUint(i%200_000, 10))
		}
	})
}

// ---- audit flood control ----

// Perf finding: a bad-token flood from 100k addresses wrote 16 MB/s of
// audit log, each address within its own budget. Denial events from all
// clients together are capped; the rest are reported as one
// audit.suppressed "*" count.
func TestAuditGlobalCap(t *testing.T) {
	t.Parallel()

	a := newAuditLimiter(auditDeniedPerSec, auditDeniedBurst, 100_000)
	now := time.Unix(1_700_000_000, 0)
	logged := 0
	reports := map[string]int{}
	report := func(k string, n int) { reports[k] += n }
	const clients = 10_000
	for i := range clients {
		if a.allow("198.51."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256), now, report) {
			logged++
		}
	}
	if logged != auditDeniedGlobalBurst {
		t.Fatalf("logged %d of %d denials, want the global burst %d", logged, clients, auditDeniedGlobalBurst)
	}
	a.flush(now.Add(2*time.Second), report)
	if reports["*"] != clients-auditDeniedGlobalBurst {
		t.Fatalf("suppressed %v, want %d under *", reports, clients-auditDeniedGlobalBurst)
	}
	// The budget refills at the global rate.
	later := now.Add(time.Second + 2*time.Second)
	n := 0
	for i := range 1000 {
		if a.allow("203.0.113."+strconv.Itoa(i%250)+"-"+strconv.Itoa(i), later, report) {
			n++
		}
	}
	if n < auditDeniedGlobalPerSec || n > 3*auditDeniedGlobalPerSec+1 {
		t.Fatalf("after 3s: %d allowed", n)
	}
	// A client over its own budget is counted under its own key, and does
	// not use up the global budget.
	b := newAuditLimiter(auditDeniedPerSec, auditDeniedBurst, 100)
	for range auditDeniedBurst + 10 {
		b.allow("noisy", now, report)
	}
	if b.global.TokensAt(now) < auditDeniedGlobalBurst-auditDeniedBurst-1 {
		t.Fatalf("global budget used by refused events: %v left", b.global.TokensAt(now))
	}
	// Nothing pending: flush takes no lock and reports nothing.
	c := newAuditLimiter(auditDeniedPerSec, auditDeniedBurst, 100)
	c.flush(now.Add(time.Hour), func(string, int) { t.Fatal("reported with nothing pending") })
}

// End to end: a flood of denials from many addresses (via a trusted proxy)
// logs at most the global burst.
func TestAuditGlobalCapEndToEnd(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.TrustedProxies = []string{"127.0.0.1", "::1"} })
	const n = auditDeniedGlobalBurst + 1000
	start := time.Now()
	for i := range n {
		// No X-Hush-Client header: a CSRF denial, audited.
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/secrets", nil)
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set("X-Forwarded-For", "198.18."+strconv.Itoa(i/250)+"."+strconv.Itoa(i%250))
		e.srv.ServeHTTP(httptest.NewRecorder(), req)
	}
	denied := 0
	for _, ev := range e.audit.events() {
		if ev.Type == events.AccessDenied {
			denied++
		}
	}
	// The burst, plus what the global rate refilled meanwhile.
	if limit := auditDeniedGlobalBurst + int(time.Since(start).Seconds()*auditDeniedGlobalPerSec) + 5; denied > limit {
		t.Fatalf("%d denial events logged for %d requests (limit %d)", denied, n, limit)
	}
}

// ---- anonymous config document ----

func TestAnonymousConfigCachedAndPerCaller(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, func(c *config.Config) {
		c.Limits.MaxSecretBytes, c.Limits.MaxSecretBytesAnonymous = 1<<20, 64<<10
		c.Auth.RequireForCreate, c.Auth.APITokens = false, nil // anonymous creation allowed (no tokens then)
	})
	get := func(env *env, hdr ...string) map[string]any {
		t.Helper()
		r := env.do("GET", "/api/config", nil, hdr...)
		if r.status != 200 || r.header.Get("Content-Type") != "application/json; charset=utf-8" {
			t.Fatalf("%d %v", r.status, r.header)
		}
		var m map[string]any
		r.json(&m)
		return m
	}
	anon := e.fresh(t)
	a := anon.do("GET", "/api/config", nil, "Accept-Language", "de")
	b := anon.do("GET", "/api/config", nil, "Accept-Language", "en", "Accept", "text/html")
	if !bytes.Equal(a.body, b.body) || a.header.Get("Vary") != "" {
		t.Fatal("the anonymous document varies between requests")
	}
	// The cached bytes are exactly what an uncached encoding produces.
	var fresh bytes.Buffer
	if err := json.NewEncoder(&fresh).Encode(e.srv.configDoc(nil, nil)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.body, fresh.Bytes()) {
		t.Fatalf("cached %s\nfresh %s", a.body, fresh.Bytes())
	}
	lim := subMap(t, get(anon), "limits")
	if lim["maxSecretBytes"] != float64(64<<10) || lim["maxSecretBytesSignedIn"] != float64(1<<20) {
		t.Fatalf("anonymous limits %v", lim)
	}
	alice := e.signedIn(t, "alice@example.com")
	m := get(alice)
	if subMap(t, m, "limits")["maxSecretBytes"] != float64(1<<20) || m["user"] == nil {
		t.Fatalf("signed-in config %v", m)
	}
	tokEnv, _ := parityEnv(t, func(c *config.Config) { c.Limits.MaxSecretBytes, c.Limits.MaxSecretBytesAnonymous = 1<<20, 64<<10 })
	if tok := subMap(t, get(tokEnv, "Authorization", "Bearer "+parityToken), "limits"); tok["maxSecretBytes"] != float64(1<<20) {
		t.Fatalf("API token limits %v", tok)
	}
	// Signing in never leaks into the cached anonymous document.
	if subMap(t, get(anon), "limits")["maxSecretBytes"] != float64(64<<10) || get(anon)["user"] != nil {
		t.Fatal("anonymous document changed")
	}
}

// ---- text secrets in the byte quotas; the anonymous limit ----

func textSecret(e *env, n int, hdr ...string) resp {
	return e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, n), "expiresIn": 3600, "oneTime": true}, hdr...)
}

// Signed-out creators get limits.max_secret_bytes_anonymous; signed-in
// users and API tokens max_secret_bytes; replies to a request the limit of
// the responder.
func TestAnonymousSecretLimit(t *testing.T) {
	t.Parallel()

	limits := func(c *config.Config) {
		c.Limits.MaxSecretBytes, c.Limits.MaxSecretBytesAnonymous = 200_000, 50_000
		c.Limits.BytesPerIPPerHour = 0
	}
	e, _ := parityEnv(t, func(c *config.Config) {
		limits(c)
		c.Auth.RequireForCreate, c.Auth.APITokens = false, nil // anonymous creation allowed (no tokens then)
	})
	anon := e.fresh(t)
	if r := textSecret(anon, 50_000); r.status != 201 {
		t.Fatalf("at the anonymous limit: %d %s", r.status, r.body)
	}
	r := textSecret(anon, 50_001)
	if r.status != 413 || errCode(r) != "too_large" || !bytes.Contains(r.body, []byte("sign in to send up to 200000")) {
		t.Fatalf("over the anonymous limit: %d %s", r.status, r.body)
	}
	// The body limit follows the anonymous limit too: a 1 MB body is cut
	// off unread.
	if r := textSecret(anon, 150_000); r.status != 413 {
		t.Fatalf("big anonymous body: %d %s", r.status, r.body)
	}
	// A declared Content-Length over the limit is refused before reading
	// (perf finding: a 1 MiB anonymous create flood), and the connection
	// is closed instead of drained.
	body := strings.NewReader(strings.Repeat("x", 1<<20))
	big := httptest.NewRequestWithContext(t.Context(), "POST", "/api/secrets", body)
	big.Header.Set("Content-Type", "application/json")
	big.Header.Set("X-Hush-Client", "1")
	big.RemoteAddr = "192.0.2.77:1"
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, big)
	if rec.Code != 413 || rec.Header().Get("Connection") != "close" || body.Len() != 1<<20 {
		t.Fatalf("declared 1 MiB: %d %q, %d bytes left unread", rec.Code, rec.Header().Get("Connection"), body.Len())
	}
	alice := e.signedIn(t, "alice@example.com")
	if r := textSecret(alice, 150_000); r.status != 201 {
		t.Fatalf("signed in: %d %s", r.status, r.body)
	}
	tokEnv, _ := parityEnv(t, limits)
	if r := textSecret(tokEnv, 150_000, "Authorization", "Bearer "+parityToken); r.status != 201 {
		t.Fatalf("API token: %d %s", r.status, r.body)
	}
	// Replies: the responder's limit (L2: a signed-out caller could
	// otherwise answer their own request to lift it).
	cr := createRequest(t, alice)
	if r := respond(anon, cr.ID, "ciphertext", envelope(false, 150_000)); r.status != 413 || errCode(r) != "too_large" {
		t.Fatalf("anonymous reply over the anonymous limit: %d %s", r.status, r.body)
	}
	if r := respond(alice, cr.ID, "ciphertext", envelope(false, 150_000)); r.status != 201 {
		t.Fatalf("signed-in reply over the anonymous limit: %d %s", r.status, r.body)
	}
	// Without sign-in configured, the message has no sign-in hint.
	plain := newEnv(t, func(c *config.Config) { c.Limits.MaxSecretBytesAnonymous = 1000 })
	if r := textSecret(plain, 1001); r.status != 413 || bytes.Contains(r.body, []byte("sign in")) {
		t.Fatalf("no auth: %d %s", r.status, r.body)
	}
	// Never above max_secret_bytes.
	c := config.Default()
	c.Limits.MaxSecretBytes, c.Limits.MaxSecretBytesAnonymous = 1000, 5000
	if err := c.Validate(); err != nil || c.Limits.MaxSecretBytesAnonymous != 1000 {
		t.Fatalf("%v %d", err, c.Limits.MaxSecretBytesAnonymous)
	}
	c.Limits.MaxSecretBytesAnonymous = 0
	if c.Validate() == nil {
		t.Fatal("0 accepted")
	}
}

// Perf finding: anonymous text creates grew the disk without bound (only
// files were counted). limits.max_total_bytes now counts text secrets
// (507 storage_full when full), released on burn, revoke and expiry, and
// re-derived hourly.
func TestTextCountsAgainstTotalBytes(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	e := newEnv(t, func(c *config.Config) { c.Limits.MaxTotalBytes = 3000; c.Limits.BytesPerIPPerHour = 0 })
	var ids []createSecretResp
	for range 3 {
		r := textSecret(e, 1000)
		if r.status != 201 {
			t.Fatalf("create: %d %s", r.status, r.body)
		}
		var c createSecretResp
		r.json(&c)
		ids = append(ids, c)
	}
	if n := totalCounter(t, e); n != 3000 {
		t.Fatalf("counter %d", n)
	}
	if r := textSecret(e, 100); r.status != 507 || errCode(r) != "storage_full" {
		t.Fatalf("over the total: %d %s", r.status, r.body)
	}
	// Burn (one-time open) releases.
	if r := e.do("POST", "/api/secrets/"+ids[0].ID+"/open", map[string]any{}); r.status != 200 {
		t.Fatalf("open: %d %s", r.status, r.body)
	}
	if n := totalCounter(t, e); n != 2000 {
		t.Fatalf("after burn: %d", n)
	}
	// Revoke releases.
	if r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *ids[1].ReceiptToken); r.status != 204 {
		t.Fatalf("revoke: %d", r.status)
	}
	if n := totalCounter(t, e); n != 1000 {
		t.Fatalf("after revoke: %d", n)
	}
	// Drift heals in the hourly re-derivation (text records counted).
	if err := e.srv.addCounter(context.Background(), totalBytesID, 777, 0, totalBytesTTL); err != nil {
		t.Fatal(err)
	}
	e.srv.RederiveTotalBytes(context.Background())
	if n := totalCounter(t, e); n != 1000 {
		t.Fatalf("re-derived %d, want 1000", n)
	}
	// Expiry releases.
	setNow(t, time.Now().Add(2*time.Hour))
	e.srv.SweepOnce(context.Background())
	if n := totalCounter(t, e); n != 0 {
		t.Fatalf("after expiry: %d", n)
	}
}

// Files disabled: the total still counts text and is still re-derived.
func TestTextTotalWithoutFiles(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Files.Enabled = false; c.Limits.MaxTotalBytes = 1 << 20 })
	if r := textSecret(e, 500); r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if err := e.srv.addCounter(context.Background(), totalBytesID, 5, 0, totalBytesTTL); err != nil {
		t.Fatal(err)
	}
	e.srv.RederiveTotalBytes(context.Background())
	if n := totalCounter(t, e); n != 500 {
		t.Fatalf("re-derived %d, want 500", n)
	}
}

// limits.bytes_per_ip_per_hour counts text secrets: 429 quota_exceeded.
func TestTextCountsAgainstBytesPerIP(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.TrustedProxies = []string{"127.0.0.1", "::1"}
		c.Limits.BytesPerIPPerHour = 2500
	})
	for range 2 {
		if r := textSecret(e, 1000, "X-Forwarded-For", "198.51.100.1"); r.status != 201 {
			t.Fatalf("create: %d %s", r.status, r.body)
		}
	}
	r := textSecret(e, 1000, "X-Forwarded-For", "198.51.100.1")
	if r.status != 429 || errCode(r) != "quota_exceeded" {
		t.Fatalf("over the hourly quota: %d %s", r.status, r.body)
	}
	if r := textSecret(e, 1000, "X-Forwarded-For", "198.51.100.2"); r.status != 201 {
		t.Fatalf("another client: %d %s", r.status, r.body)
	}
	if r := textSecret(e, 400, "X-Forwarded-For", "198.51.100.1"); r.status != 201 {
		t.Fatalf("the refusal stayed charged: %d %s", r.status, r.body)
	}
}

// ---- HTTP/2 stream timers ----

// The stream timers never touch a finished handler's writer: a deadline
// firing as the handler returns is harmless (it would panic in the h2
// server otherwise), and a slow handler's stream is still cut.
func TestH2StreamTimersAfterHandler(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.HTTP.APIReadTimeout, c.HTTP.APIWriteTimeout = config.Duration(time.Millisecond), config.Duration(time.Millisecond)
	})
	ts := httptest.NewUnstartedServer(e.srv)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)
	c := ts.Client()
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			req, _ := http.NewRequestWithContext(t.Context(), "GET", ts.URL+"/api/config", nil)
			if res, err := c.Do(req); err == nil {
				_ = res.Body.Close() // reset or not: only the server's survival matters
			}
		})
	}
	wg.Wait()
	if r, err := c.Get(ts.URL + "/healthz"); err == nil { //nolint:noctx // test request
		_ = r.Body.Close()
	}
}

// Rapid resets with the rate limiter on are refused before any deadline
// timer is armed (rateLimit runs before deadlines).
func TestRateLimitBeforeDeadlines(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.RateLimit = config.RateLimit{Enabled: true, PerMinute: 30, Burst: 10, RequestsPerMinute: 60, RequestsBurst: 1,
			MaxTrackedClients: 1000, PrefixMultiplier: 8}
	})
	called := 0
	h := e.srv.rateLimit(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ }))
	for range 5 {
		req := httptest.NewRequestWithContext(t.Context(), "GET", "/api/config", nil)
		req.RemoteAddr = "192.0.2.1:1"
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if called != 1 {
		t.Fatalf("inner handler ran %d times", called)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), "GET", "/api/config", nil)
	req.RemoteAddr = "192.0.2.1:1"
	h.ServeHTTP(rec, req)
	if rec.Code != 429 || rec.Body.String() != string(body429) || rec.Header().Get("Retry-After") == "" ||
		rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("%d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	var v apiErr
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || v.Code != "rate_limited" {
		t.Fatalf("%s", rec.Body)
	}
}
