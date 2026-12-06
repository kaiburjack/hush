package main

import (
	"flag"
	"net"
	"net/http"
	"time"
)

// Client-side timeouts. Two rules keep them consistent with the server's
// (configurable) http.api_read/api_write/transfer_idle/idle_timeout:
//   - request deadlines are LONGER than the server's own for the same step,
//     so the user sees the server's clear error rather than a client abort;
//   - the pooled-connection idle timeout is SHORTER than the server's, so the
//     client never reuses a connection the server has just closed.
//
// Tests shorten the defaults through env.timeouts.
const (
	defaultCallTimeout = 2 * time.Minute  // a whole JSON API call (--timeout)
	defaultIdleTimeout = 90 * time.Second // no progress on a body or for headers (--idle-timeout); server transfer_idle defaults to 60s
)

const (
	maxTimeout      = 24 * time.Hour
	dialTimeout     = 15 * time.Second
	tlsTimeout      = 10 * time.Second
	expectTimeout   = 1 * time.Second
	poolIdleTimeout = 30 * time.Second // below any sane server idle_timeout
)

type timeouts struct {
	call, idle time.Duration
}

type timeoutFlags struct {
	call, idle *string
	fs         *flag.FlagSet
}

func addTimeoutFlags(fs *flag.FlagSet) timeoutFlags {
	return timeoutFlags{call: fs.String("timeout", "", ""), idle: fs.String("idle-timeout", "", ""), fs: fs}
}

// resolve applies flag > env > default and validates the values.
func (f timeoutFlags) resolve(e env) (timeouts, error) {
	to := timeouts{call: defaultCallTimeout, idle: defaultIdleTimeout}
	if e.timeouts != nil {
		to = *e.timeouts
	}
	for _, x := range []struct {
		flag, env string
		val       string
		dst       *time.Duration
	}{
		{"--timeout", "HUSH_TIMEOUT", pick(*f.call, e.getenv("HUSH_TIMEOUT")), &to.call},
		{"--idle-timeout", "HUSH_IDLE_TIMEOUT", pick(*f.idle, e.getenv("HUSH_IDLE_TIMEOUT")), &to.idle},
	} {
		if x.val == "" {
			continue
		}
		d, err := time.ParseDuration(x.val)
		if err != nil || d <= 0 || d > maxTimeout {
			return to, usageErr("%s (or %s) must be a duration between 1ms and %v, like 90s or 5m: %q", x.flag, x.env, maxTimeout, x.val)
		}
		*x.dst = d
	}
	return to, nil
}

// newTransport sets every timeout explicitly instead of inheriting
// http.DefaultTransport's.
func newTransport(idle time.Duration) *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   tlsTimeout,
		ExpectContinueTimeout: expectTimeout,
		IdleConnTimeout:       poolIdleTimeout,
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   2,
		// After an upload the server may still be committing it (e.g. to
		// S3), so headers can take a while; silence beyond the idle limit
		// is a stall.
		ResponseHeaderTimeout: idle,
	}
}

// setTimeouts applies resolved timeouts to the client.
func (c *client) setTimeouts(to timeouts) {
	c.callTimeout, c.idle = to.call, to.idle
	c.tr.ResponseHeaderTimeout = to.idle
}
