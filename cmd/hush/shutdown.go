package main

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"time"
)

// ---- connection tracking ----

// connTracker follows the server's connections via http.Server.ConnState.
type connTracker struct {
	mu      sync.Mutex
	conns   map[net.Conn]connInfo
	changed chan struct{} // signalled (non-blocking) when a connection closes
}

type connInfo struct {
	st    http.ConnState
	since time.Time // when it entered st
}

func newConnTracker() *connTracker {
	return &connTracker{conns: map[net.Conn]connInfo{}, changed: make(chan struct{}, 1)}
}

func (t *connTracker) track(c net.Conn, st http.ConnState) {
	t.mu.Lock()
	switch st {
	case http.StateClosed, http.StateHijacked:
		delete(t.conns, c)
		select {
		case t.changed <- struct{}{}:
		default:
		}
	default:
		t.conns[c] = connInfo{st: st, since: time.Now()}
	}
	t.mu.Unlock()
}

// evictIdle closes the keep-alive connection that has been idle longest
// (at least minIdle), to admit a new connection at the max_connections cap
// (connlimit.Listener.Evict). Connections from peers for which keep returns
// true (trusted proxies, whose pooled connections are reused at any moment)
// are taken only when no other idle connection qualifies. It closes the
// underlying socket, not a TLS layer (whose close_notify write could block
// the accept loop), so the slot is free when it returns.
func (t *connTracker) evictIdle(minIdle time.Duration, keep func(net.Conn) bool) bool {
	now := time.Now()
	var victim, kept net.Conn
	var oldest, oldestKept time.Time
	t.mu.Lock()
	for c, ci := range t.conns {
		if ci.st != http.StateIdle || now.Sub(ci.since) < minIdle {
			continue
		}
		if keep != nil && keep(c) {
			if kept == nil || ci.since.Before(oldestKept) {
				kept, oldestKept = c, ci.since
			}
			continue
		}
		if victim == nil || ci.since.Before(oldest) {
			victim, oldest = c, ci.since
		}
	}
	if victim == nil {
		victim = kept
	}
	if victim != nil {
		delete(t.conns, victim) // never picked twice (its StateClosed then deletes nothing)
	}
	t.mu.Unlock()
	if victim == nil {
		return false
	}
	if nc, ok := victim.(interface{ NetConn() net.Conn }); ok { // *tls.Conn
		victim = nc.NetConn()
	}
	_ = victim.Close() // the server's read loop then ends the connection
	return true
}

func (t *connTracker) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.conns)
}

// byState counts open connections per state ("active", "idle", "new").
func (t *connTracker) byState() map[string]int {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]int{}
	for _, ci := range t.conns {
		out[ci.st.String()]++
	}
	return out
}

// ---- startup retries ----

// startupBackoff: first delay and cap of the exponential startup backoff
// (the default of runOpts.startupBackoff).
var startupBackoff = [2]time.Duration{500 * time.Millisecond, 5 * time.Second}

// retryStartup runs fn until it succeeds or ctx (startup_timeout) ends,
// with exponential backoff and jitter, logging each failed attempt. Only
// network backends (retry=true) are retried; local ones fail at once.
// Errors from the backends never contain credentials (see store.RedactURL).
func retryStartup(ctx context.Context, log *slog.Logger, backoff [2]time.Duration, what string, retry bool, fn func(context.Context) error) error {
	delay := backoff[0]
	for attempt := 1; ; attempt++ {
		err := fn(ctx)
		if err == nil {
			if attempt > 1 {
				log.Info("startup: connected", "backend", what, "attempt", attempt)
			}
			return nil
		}
		if !retry {
			return err
		}
		// ±25% jitter so replicas restarting together don't retry in lockstep.
		sleep := time.Duration(float64(delay) * (0.75 + 0.5*rand.Float64())) //nolint:gosec // G404: jitter, not security
		log.Warn("startup: backend unavailable, retrying", "backend", what, "attempt", attempt, "in", sleep.Round(time.Millisecond), "err", err)
		select {
		case <-ctx.Done():
			return errors.Join(errors.New("startup_timeout exceeded"), err)
		case <-time.After(sleep):
		}
		delay = min(delay*2, backoff[1])
	}
}

// ---- graceful shutdown ----

// shutdownPhase4Reserve is the part of shutdown_timeout kept for stopping
// background work after the HTTP server is done.
func shutdownPhase4Reserve(total time.Duration) time.Duration { return min(total/5, 5*time.Second) }

// shutdown runs the shutdown phases (DESIGN "Graceful shutdown") after the
// first signal and returns the exit code: 0 when everything finished in
// time, 1 when connections had to be cut or background work overran.
func (a *app) shutdown(o runOpts, errc <-chan error) int {
	h := a.cfg.HTTP
	begin := time.Now()
	deadline := begin.Add(h.ShutdownTimeout.D())
	// A second signal exits immediately.
	go func() {
		if sig, ok := <-o.sigs; ok {
			a.log.Error("shutdown: second signal, exiting immediately", "signal", sig.String())
			o.hardExit(2)
		}
	}()

	// Phase 0: /readyz answers 503 (load balancers stop routing here);
	// /healthz stays 200 so orchestrators don't restart us.
	a.srv.SetNotReady()
	a.log.Info("shutdown phase 0: not ready", "budget", h.ShutdownTimeout.D())

	// Phase 1: keep serving normally while load balancers notice.
	if d := h.ShutdownDelay.D(); d > 0 {
		a.log.Info("shutdown phase 1: delay", "for", d)
		time.Sleep(d)
	}

	// Phase 2: drain. The listener stays open and keep-alives stay on (both
	// SetKeepAlivesEnabled(false) and Shutdown close idle HTTP/1 connections
	// at once, racing clients that are about to reuse them). Instead every
	// HTTP/1.x response says "Connection: close", and idle connections are
	// left for clients to close (idle_timeout remains the server's fallback).
	a.srv.StartDrain()
	if d := h.ShutdownDrain.D(); d > 0 {
		a.log.Info("shutdown phase 2: drain", "for", d, "connections", a.conns.count())
		end := time.NewTimer(d)
		tick := time.NewTicker(50 * time.Millisecond)
	drain:
		for a.conns.count() > 0 {
			select {
			case <-end.C:
				break drain
			case <-a.conns.changed:
			case <-tick.C:
			}
		}
		end.Stop()
		tick.Stop()
		a.log.Info("shutdown phase 2: drain done", "after", time.Since(begin).Round(time.Millisecond), "connections", a.conns.count())
	}

	// Phase 3: Shutdown closes the listener and idle connections, sends
	// HTTP/2 GOAWAY and waits for active requests, keeping a reserve of the
	// budget for phase 4. At its deadline the remaining connections are cut.
	code := 0
	httpDeadline := deadline.Add(-shutdownPhase4Reserve(h.ShutdownTimeout.D()))
	a.log.Info("shutdown phase 3: closing listener, waiting for requests", "until", time.Until(httpDeadline).Round(time.Millisecond))
	ctx, cancel := context.WithDeadline(context.Background(), httpDeadline)
	err := a.hs.Shutdown(ctx)
	cancel()
	if err != nil {
		states := a.conns.byState()
		n := a.conns.count()
		_ = a.hs.Close()
		a.log.Error("shutdown phase 3: budget exhausted, connections cut", "count", n, "states", states)
		code = 1
	}
	_ = <-errc // Serve has returned (its error is http.ErrServerClosed)

	// Phase 4: stop background work in order, within the remaining budget.
	ctx, cancel = context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if !a.closeBackground(ctx) {
		code = 1
	}
	a.log.Info("shutdown complete", "took", time.Since(begin).Round(time.Millisecond), "exit", code)
	return code
}

// inflightWait bounds how long shutdown waits for running request handlers
// before closing the store (var for tests).
var inflightWait = 3 * time.Second

// waitCtx waits for done or ctx; it reports whether done happened.
func waitCtx(ctx context.Context, done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}

// closeBackground stops background work in dependency order, each step
// bounded by ctx: sweeper, server background jobs, mail, webhooks, metrics
// listener, then the audit log and the store (only once nothing can use
// them). It reports whether everything stopped in time.
func (a *app) closeBackground(ctx context.Context) bool {
	ok := true
	if a.stopBG != nil {
		a.stopBG()
		if !waitCtx(ctx, a.sweeper) {
			a.log.Error("shutdown: sweeper did not stop in time")
			ok = false
		} else {
			a.log.Info("shutdown phase 4: sweeper stopped")
		}
	}
	if a.srv != nil {
		// Handlers still running (connections were cut at the phase 3
		// deadline, or detached cleanup after a response) must finish
		// before the store closes under them; wait a bounded moment.
		ictx, cancel := context.WithTimeout(ctx, inflightWait)
		idle := a.srv.WaitIdle(ictx)
		cancel()
		if !idle {
			a.log.Error("shutdown: request handlers still running")
			ok = false
		}
		done := make(chan struct{})
		go func() { a.srv.Close(); close(done) }()
		if !waitCtx(ctx, done) {
			a.log.Error("shutdown: server background work did not finish in time")
			ok = false
		}
	}
	if a.mailer != nil {
		n := a.mailer.Shutdown(ctx)
		a.log.Info("shutdown phase 4: mailer stopped", "dropped", n)
	}
	if a.hooks != nil {
		n := a.hooks.Shutdown(ctx)
		a.log.Info("shutdown phase 4: webhooks stopped", "dropped", n)
	}
	if a.ms != nil {
		if err := a.ms.Shutdown(ctx); err != nil {
			_ = a.ms.Close()
		}
	}
	if !ok {
		// Something may still use the store: leave it to process exit.
		a.log.Error("shutdown: leaving the store open (background work still running)")
		return false
	}
	a.closeStores()
	return true
}

func (a *app) closeStores() {
	if a.al != nil {
		if err := a.al.Close(); err != nil {
			a.log.Error("audit log close", "err", err)
		}
		a.al = nil
	}
	if a.st != nil {
		if err := a.st.Close(); err != nil {
			a.log.Error("store close", "err", err)
		}
		a.st = nil
	}
}
