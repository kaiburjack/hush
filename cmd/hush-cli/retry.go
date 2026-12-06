package main

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Retries. Idempotent reads (config, secret status) are retried via
// request.retry. File uploads and downloads have retry loops of their own
// that reuse their token (upload in send.go, fetchDownload in open.go).
// Anything that creates, burns (open) or deletes is sent exactly once.
const (
	maxAttempts   = 3
	backoffBase   = 250 * time.Millisecond
	backoffCap    = 4 * time.Second
	retryAfterCap = 30 * time.Second
)

// clock is the time source for retries and waits: the client carries one
// (realClock unless env.clock injects a fake for tests).
type clock struct {
	now    func() time.Time
	sleep  func(ctx context.Context, d time.Duration) error
	jitter func(n int64) int64 // uniform in [0, n]
}

var realClock = clock{
	now: time.Now,
	sleep: func(ctx context.Context, d time.Duration) error {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	},
	jitter: func(n int64) int64 { return rand.Int64N(n + 1) }, //nolint:gosec // G404: retry jitter, not a secret; uniform in [0, n]
}

// backoff is full-jitter exponential backoff before retry number i (1-based):
// uniform in [0, min(cap, base·2^(i-1))].
func (k clock) backoff(i int) time.Duration {
	ceil := backoffCap
	if i <= 5 {
		ceil = min(backoffCap, backoffBase<<(i-1))
	}
	return time.Duration(k.jitter(int64(ceil)))
}

// retryableErr marks a transport failure that is safe to retry for an
// idempotent request (the error is still a *cliError underneath).
type retryableErr struct{ err error }

func (e *retryableErr) Error() string { return e.err.Error() }
func (e *retryableErr) Unwrap() error { return e.err }

// isRetryableNetErr: dial errors (refused, unreachable, dial timeout), a TLS
// handshake timeout, or EOF before any response.
func isRetryableNetErr(err error) bool {
	var op *net.OpError
	switch {
	case errors.As(err, &op) && op.Op == "dial":
		return true
	case errors.Is(err, syscall.ECONNREFUSED):
		return true
	case strings.Contains(err.Error(), "TLS handshake timeout"):
		return true
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return true
	}
	return false
}

func retryableStatus(ae *apiError) bool {
	if ae.Code == "outcome_unknown" {
		return false // the server may have acted: never repeat
	}
	switch ae.Status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// parseRetryAfter reads Retry-After as seconds or an HTTP date; -1 if absent
// or invalid.
func (k clock) parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return -1
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n < 0 {
			return -1
		}
		if n > int64(24*time.Hour/time.Second) {
			n = int64(24 * time.Hour / time.Second)
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(0, t.Sub(k.now()))
	}
	return -1
}

func secondsCeil(d time.Duration) int64 {
	return int64((d + time.Second - 1) / time.Second)
}

// withRetries runs attempt up to maxAttempts times for retryable failures,
// within ctx's deadline (the --timeout budget) and until Ctrl-C.
func (k clock) withRetries(ctx, parent context.Context, attempt func() error) error {
	var err error
	for i := 1; ; i++ {
		err = attempt()
		if err == nil || i >= maxAttempts || parent.Err() != nil {
			return err
		}
		var delay time.Duration
		var ae *apiError
		var re *retryableErr
		switch {
		case errors.As(err, &ae) && retryableStatus(ae):
			delay = k.backoff(i)
			if ae.RetryAfter >= 0 {
				delay = min(ae.RetryAfter, retryAfterCap)
			}
		case errors.As(err, &re):
			delay = k.backoff(i)
		default:
			return err
		}
		if dl, ok := ctx.Deadline(); ok && k.now().Add(delay).After(dl) {
			if ae != nil && ae.RetryAfter >= 0 {
				return serverErr("server busy, retry after %ds (%v)", secondsCeil(ae.RetryAfter), ae)
			}
			return err
		}
		if serr := k.sleep(ctx, delay); serr != nil {
			if parent.Err() != nil {
				return parent.Err()
			}
			return err
		}
	}
}
