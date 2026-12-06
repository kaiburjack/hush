// Package webhook delivers signed lifecycle events to configured endpoints.
//
// Each delivery is a POST with a JSON body and the headers
//
//	Hush-Webhook-Id:        evt_...
//	Hush-Webhook-Timestamp: <unix seconds>
//	Hush-Webhook-Signature: v1=<hex HMAC-SHA256(secret, id + "." + timestamp + "." + body)>
//
// Receivers should verify the signature with a constant-time comparison and
// reject timestamps older than a few minutes to prevent replay.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

const (
	HeaderID        = "Hush-Webhook-Id"
	HeaderTimestamp = "Hush-Webhook-Timestamp"
	HeaderSignature = "Hush-Webhook-Signature"
)

type Payload struct {
	ID        string         `json:"id"`
	Type      events.Type    `json:"type"`
	CreatedAt time.Time      `json:"createdAt"`
	Data      map[string]any `json:"data"`
}

type delivery struct {
	hook    *hook
	id      string
	event   string
	body    []byte
	attempt int
}

// hook is a configured endpoint and its failure counters. Logs name it by
// label and scheme://host only: the URL's path and query may carry a
// token (Slack, Discord and Teams webhooks keep theirs in the path).
type hook struct {
	cfg   config.Webhook
	label string // webhooks[].name, else "webhook-<index>"
	host  string // scheme://host[:port]

	mu                       sync.Mutex
	lastLog                  time.Time
	retries, failed, dropped int
	lastStatus               int
	lastErr                  string
}

// Dispatcher queues events and delivers them with retries.
type Dispatcher struct {
	hooks   []*hook
	client  *http.Client
	queue   chan delivery
	backoff []time.Duration
	wg      sync.WaitGroup
	workers sync.WaitGroup
	// drain (closed by Shutdown): workers exit once the queue is empty, and
	// deliveries waiting to retry are dropped.
	drain     chan struct{}
	drainOnce sync.Once
	ctx       context.Context
	cancel    context.CancelFunc
	// OnResult is called after each attempt (tests).
	OnResult func(url string, ok bool)
	// OnOutcome is called once per delivery with its final outcome:
	// delivered, failed (retries exhausted) or dropped (queue full, or
	// still pending at Close).
	OnOutcome func(event, outcome string)

	// OnRetry is called with the attempt number and delay before a retry (tests).
	OnRetry func(attempt int, delay time.Duration)

	jitter  func(time.Duration) time.Duration // ±20%; nil in tests that need exact timing
	dropped atomic.Int64                      // deliveries abandoned at Close
	// retrying counts deliveries sleeping until their next attempt; it is
	// capped at maxPending so a dead endpoint can't pile up goroutines.
	retrying   atomic.Int64
	maxPending int
	// log receives the dispatcher's logs; nil means slog.Default() (tests
	// set it, like the hooks above, before the first event).
	log *slog.Logger
}

// defaultMaxPending caps deliveries waiting to retry (each is a sleeping
// goroutine); the queue itself is bounded by its channel capacity.
const defaultMaxPending = 4096

func (d *Dispatcher) logger() *slog.Logger {
	if d.log != nil {
		return d.log
	}
	return slog.Default()
}

func (d *Dispatcher) outcome(event, o string) {
	if d.OnOutcome != nil {
		d.OnOutcome(event, o)
	}
}

// logInterval: at most one problem summary per hook per interval (var for tests).
var logInterval = time.Minute

func NewDispatcher(hooks []config.Webhook) *Dispatcher {
	ctx, cancel := context.WithCancel(context.Background())
	hs := make([]*hook, len(hooks))
	for i, c := range hooks {
		h := &hook{cfg: c, label: c.Name, host: hostOf(c.URL)}
		if h.label == "" {
			h.label = "webhook-" + strconv.Itoa(i)
		}
		hs[i] = h
	}
	d := &Dispatcher{
		hooks: hs,
		client: &http.Client{Timeout: 10 * time.Second,
			Transport: newTransport(),
			// Never follow redirects: a compromised or misconfigured endpoint
			// must not be able to bounce signed payloads to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		jitter:  jitter,
		queue:   make(chan delivery, 1024),
		backoff: []time.Duration{time.Second, 5 * time.Second, 30 * time.Second, 2 * time.Minute},
		ctx:     ctx,
		cancel:  cancel,
		drain:   make(chan struct{}),

		maxPending: defaultMaxPending,
	}
	for range 4 {
		d.workers.Add(1)
		go d.worker()
	}
	return d
}

// SetBackoff overrides retry delays (tests).
func (d *Dispatcher) SetBackoff(b []time.Duration) { d.backoff = b }

// idleConnTimeout closes pooled connections to receivers before typical
// server-side idle timeouts (the client must time out first).
const idleConnTimeout = 30 * time.Second

func newTransport() *http.Transport {
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr := dt.Clone()
		tr.IdleConnTimeout = idleConnTimeout
		return tr
	}
	// http.DefaultTransport was replaced by something else: start from the
	// stdlib defaults that matter here.
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       idleConnTimeout,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// maxRetryAfter caps a receiver's Retry-After.
const maxRetryAfter = 5 * time.Minute

// retryable: network errors and timeouts, 408, 425, 429 and 5xx. Any other
// 4xx is the receiver rejecting this delivery; retrying won't help.
func retryable(err error, status int) bool {
	if err != nil {
		return true
	}
	switch status {
	case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests:
		return true
	}
	return status >= 500
}

// jitter spreads d by ±20%.
func jitter(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.8 + 0.4*mrand.Float64())) //nolint:gosec // G404: retry jitter needs no unpredictability, crypto/rand would add nothing
}

// retryAfter parses Retry-After (delta-seconds or an HTTP date).
func retryAfter(h http.Header, now time.Time) (time.Duration, bool) {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n < 0 {
			return 0, false
		}
		return min(time.Duration(n)*time.Second, maxRetryAfter), true
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(t.Sub(now), 0), maxRetryAfter), true
	}
	return 0, false
}

// hostOf is scheme://host[:port] of a webhook URL: never its userinfo,
// path, query or fragment.
func hostOf(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "(invalid URL)"
	}
	return u.Scheme + "://" + u.Host
}

// errText describes a failed request without the URL: net/http's
// *url.Error embeds it (with userinfo merely masked), so only its
// operation and cause are kept.
func errText(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Op + ": " + ue.Err.Error()
	}
	return "request failed"
}

// reservedData are payload data keys set by the dispatcher; event details
// never override them.
var reservedData = map[string]bool{"actor": true, "secretFingerprint": true, "requestFingerprint": true,
	"id": true, "type": true, "time": true, "createdAt": true}

// problem records a failed attempt (kind: retry, failed or dropped) and
// logs at most one summary line per hook per logInterval, with the counts
// since the previous line.
func (d *Dispatcher) problem(h *hook, kind string, status int, errMsg string) {
	h.mu.Lock()
	switch kind {
	case "retry":
		h.retries++
	case "failed":
		h.failed++
	default:
		h.dropped++
	}
	if status != 0 || errMsg != "" {
		h.lastStatus, h.lastErr = status, errMsg
	}
	now := time.Now()
	if !h.lastLog.IsZero() && now.Sub(h.lastLog) < logInterval {
		h.mu.Unlock()
		return
	}
	h.lastLog = now
	h.mu.Unlock()
	d.summary(h)
}

// summary logs and resets a hook's counters (nothing when they are zero).
func (d *Dispatcher) summary(h *hook) {
	h.mu.Lock()
	retries, failed, dropped, st, e := h.retries, h.failed, h.dropped, h.lastStatus, h.lastErr
	h.retries, h.failed, h.dropped = 0, 0, 0
	h.mu.Unlock()
	if retries+failed+dropped == 0 {
		return
	}
	attrs := []any{"hook", h.label, "host", h.host, "retried", retries, "failed", failed, "dropped", dropped,
		"last_status", st, "last_error", e, "interval", logInterval}
	if failed+dropped > 0 {
		d.logger().Error("webhook delivery problems", attrs...)
	} else {
		d.logger().Warn("webhook delivery problems", attrs...)
	}
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return "evt_" + hex.EncodeToString(b)
}

// Handle implements events.Handler.
func (d *Dispatcher) Handle(_ context.Context, e events.Event) {
	if !events.WebhookTypes[e.Type] {
		return
	}
	// Fingerprints only: a raw secret or request ID is a capability (DESIGN §2.6).
	e = e.Sanitize()
	data := map[string]any{"actor": e.Actor}
	if e.SecretFingerprint != "" {
		data["secretFingerprint"] = e.SecretFingerprint
	}
	if e.RequestFingerprint != "" {
		data["requestFingerprint"] = e.RequestFingerprint
	}
	for k, v := range e.Details {
		if !reservedData[k] {
			data[k] = v
		}
	}
	p := Payload{ID: newID(), Type: e.Type, CreatedAt: e.Time, Data: data}
	body, err := json.Marshal(p)
	if err != nil {
		d.logger().Error("webhook marshal", "err", err)
		return
	}
	for _, h := range d.hooks {
		if len(h.cfg.Events) > 0 && !slices.Contains(h.cfg.Events, string(e.Type)) {
			continue
		}
		if d.ctx.Err() != nil || d.draining() {
			d.dropped.Add(1)
			d.outcome(string(e.Type), "dropped") // closed or shutting down
			continue
		}
		select {
		case d.queue <- delivery{hook: h, id: p.ID, event: string(e.Type), body: body}:
		default:
			d.problem(h, "dropped", 0, "queue full")
			d.outcome(string(e.Type), "dropped")
		}
	}
}

// Sign computes the signature header value.
func Sign(secret, id string, ts int64, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(id + "." + strconv.FormatInt(ts, 10) + ".")) // hash.Hash.Write never fails
	m.Write(body)
	return "v1=" + hex.EncodeToString(m.Sum(nil))
}

// Verify checks a delivery's signature and freshness; receivers can use it.
func Verify(secret string, h http.Header, body []byte, tolerance time.Duration, now time.Time) error {
	ts, err := strconv.ParseInt(h.Get(HeaderTimestamp), 10, 64)
	if err != nil {
		return fmt.Errorf("bad timestamp")
	}
	if d := now.Sub(time.Unix(ts, 0)); d > tolerance || d < -tolerance {
		return fmt.Errorf("timestamp outside tolerance")
	}
	want := Sign(secret, h.Get(HeaderID), ts, body)
	for _, got := range strings.Split(h.Get(HeaderSignature), ",") {
		if hmac.Equal([]byte(strings.TrimSpace(got)), []byte(want)) {
			return nil
		}
	}
	return fmt.Errorf("signature mismatch")
}

func (d *Dispatcher) worker() {
	defer d.workers.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case job := <-d.queue:
			d.deliver(job)
		case <-d.drain:
			select { // flushing: exit once the queue is empty
			case job := <-d.queue:
				d.deliver(job)
			default:
				return
			}
		}
	}
}

func (d *Dispatcher) deliver(job delivery) {
	ts := time.Now().Unix()
	req, err := http.NewRequestWithContext(d.ctx, http.MethodPost, job.hook.cfg.URL, bytes.NewReader(job.body))
	if err != nil {
		d.problem(job.hook, "failed", 0, "invalid request")
		d.outcome(job.event, "failed")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Hush-Webhook/1")
	req.Header.Set(HeaderID, job.id)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, Sign(job.hook.cfg.Secret, job.id, ts, job.body))
	resp, err := d.client.Do(req)
	ok := err == nil && resp.StatusCode >= 200 && resp.StatusCode < 300
	if resp != nil {
		// Draining and closing only lets the connection be reused; the
		// outcome is already decided by the status code.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}
	if d.OnResult != nil {
		d.OnResult(job.hook.cfg.URL, ok)
	}
	if ok {
		d.outcome(job.event, "delivered")
		return
	}
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	if d.ctx.Err() != nil || d.draining() { // shutting down: no retry
		d.drop(job)
		return
	}
	msg := ""
	if err != nil {
		msg = errText(err)
	}
	if !retryable(err, status) || job.attempt >= len(d.backoff) {
		d.problem(job.hook, "failed", status, msg)
		d.outcome(job.event, "failed")
		return
	}
	delay := d.backoff[job.attempt]
	if d.jitter != nil {
		delay = d.jitter(delay)
	}
	if resp != nil && (status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) {
		if ra, ok := retryAfter(resp.Header, time.Now()); ok && ra > delay {
			delay = ra // honour the receiver, never below our schedule
		}
	}
	// Reserve a retry slot atomically: a separate load-then-add would let
	// concurrent workers overshoot the cap. The queue has its own bound.
	if d.retrying.Add(1) > int64(d.maxPending) {
		d.retrying.Add(-1)
		d.problem(job.hook, "dropped", status, "retry backlog full")
		d.outcome(job.event, "dropped")
		return
	}
	job.attempt++
	if d.OnRetry != nil {
		d.OnRetry(job.attempt, delay)
	}
	d.problem(job.hook, "retry", status, msg)
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		defer d.retrying.Add(-1)
		select {
		case <-time.After(delay):
			select {
			case d.queue <- job:
			case <-d.ctx.Done():
				d.drop(job)
			case <-d.drain:
				d.drop(job)
			}
		case <-d.ctx.Done():
			d.drop(job)
		case <-d.drain: // shutting down: don't wait for a retry
			d.drop(job)
		}
	}()
}

// drop records a delivery abandoned at shutdown.
func (d *Dispatcher) drop(job delivery) {
	d.dropped.Add(1)
	d.outcome(job.event, "dropped")
}

func (d *Dispatcher) draining() bool {
	select {
	case <-d.drain:
		return true
	default:
		return false
	}
}

// Shutdown delivers the queued events (one attempt each; deliveries waiting
// to retry are dropped) until ctx ends, then stops like Close. It returns
// the number of deliveries dropped.
func (d *Dispatcher) Shutdown(ctx context.Context) int {
	d.drainOnce.Do(func() { close(d.drain) })
	done := make(chan struct{})
	go func() { d.workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return d.stop()
}

// Close stops the workers, cancels deliveries in flight and records every
// queued or retrying delivery as dropped, with one summary log line.
func (d *Dispatcher) Close() { d.stop() }

func (d *Dispatcher) stop() int {
	d.cancel()
	d.workers.Wait()
	d.wg.Wait()
	for {
		select {
		case job := <-d.queue:
			d.drop(job)
			continue
		default:
		}
		break
	}
	for _, h := range d.hooks {
		d.summary(h) // counts since the last summary line
	}
	n := d.dropped.Load()
	if n > 0 {
		d.logger().Warn("webhook dispatcher closed: undelivered events dropped", "count", n)
	}
	return int(n)
}
