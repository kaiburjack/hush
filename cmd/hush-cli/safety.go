package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// termSafe makes text from the sender or the server safe to print on a
// terminal: C0/C1 controls (escape sequences, carriage returns, bells), DEL,
// bidi overrides and line/paragraph separators are shown escaped (\x1b,
// \u202e) instead of being interpreted, and invalid UTF-8 bytes as \xNN.
// keepNewlines keeps '\n' (and '\t') for multi-line text such as notes.
func termSafe(s string, keepNewlines bool) string {
	clean := true
	for i, r := range s {
		if r == utf8.RuneError && !strings.HasPrefix(s[i:], "�") || unsafeRune(r, keepNewlines) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n <= 1:
			outf(&b, `\x%02x`, s[i])
		case unsafeRune(r, keepNewlines):
			if r < 0x100 {
				outf(&b, `\x%02x`, r)
			} else {
				outf(&b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
		i += n
	}
	return b.String()
}

func unsafeRune(r rune, keepNewlines bool) bool {
	if keepNewlines && (r == '\n' || r == '\t') {
		return false
	}
	return r < 0x20 || (r >= 0x7f && r < 0xa0) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029'
}

// redactURL removes what must never appear in an error message or log: the
// fragment (a Hush link's decryption key) and userinfo (credentials). It
// works on strings that do not parse as URLs too, and is terminal-safe.
func redactURL(raw string) string {
	s := raw
	suffix := ""
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s, suffix = s[:i], "#<key removed>"
	}
	// Authority: after "scheme://" (or "//") up to the first '/', '?' or '\'.
	if i := strings.Index(s, "//"); i >= 0 {
		start := i + 2
		end := len(s)
		if j := strings.IndexAny(s[start:], "/?\\"); j >= 0 {
			end = start + j
		}
		if at := strings.LastIndexByte(s[start:end], '@'); at >= 0 {
			s = s[:start] + "<credentials removed>@" + s[start+at+1:]
		}
	} else if at := strings.LastIndexByte(s, '@'); at >= 0 {
		s = "<credentials removed>@" + s[at+1:]
	}
	return termSafe(s, false) + suffix
}

var errIdle = errors.New("the server stopped sending or receiving data")

// idleBody cancels its request when a Read blocks for longer than idle:
// a slow-loris server cannot hold the CLI forever. Time spent by the caller
// between reads (writing to disk) does not count.
type idleBody struct {
	io.ReadCloser
	timer *time.Timer
	idle  time.Duration
	ctx   context.Context
	stop  context.CancelCauseFunc
	once  sync.Once
}

func newIdleBody(ctx context.Context, rc io.ReadCloser, idle time.Duration, cancel context.CancelCauseFunc) *idleBody {
	t := time.AfterFunc(idle, func() { cancel(errIdle) })
	t.Stop()
	return &idleBody{ReadCloser: rc, timer: t, idle: idle, ctx: ctx, stop: cancel}
}

func (b *idleBody) Read(p []byte) (int, error) {
	b.timer.Reset(b.idle)
	n, err := b.ReadCloser.Read(p)
	b.timer.Stop()
	if err != nil && errors.Is(context.Cause(b.ctx), errIdle) {
		err = fmt.Errorf("%w: no progress for %v (raise with --idle-timeout)", errIdle, b.idle)
	}
	return n, err
}

func (b *idleBody) Close() error {
	b.timer.Stop()
	err := b.ReadCloser.Close()
	b.once.Do(func() { b.stop(nil) })
	return err
}

// idleSource guards a streamed request body: the transport calls Read when it
// can write more, so a server that stops reading stalls the gap between
// reads. That gap is what is timed here.
type idleSource struct {
	r     io.Reader
	timer *time.Timer
	idle  time.Duration
}

func newIdleSource(r io.Reader, idle time.Duration, cancel context.CancelCauseFunc) *idleSource {
	return &idleSource{r: r, idle: idle, timer: time.AfterFunc(idle, func() { cancel(errIdle) })}
}

func (s *idleSource) Read(p []byte) (int, error) {
	s.timer.Stop()
	n, err := s.r.Read(p)
	if err == nil {
		s.timer.Reset(s.idle)
	}
	return n, err
}

func (s *idleSource) done() { s.timer.Stop() }

var errOversize = errors.New("the server sent more data than this file can have")

// capReader fails as soon as more than max bytes arrive, so a hostile
// server cannot stream an endless (or just larger) body to disk.
type capReader struct {
	r    io.Reader
	left int64
	over bool
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.over {
		return 0, errOversize
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		c.over = true
		return n + int(c.left), errOversize // hand out only the allowed bytes
	}
	return n, err
}

// readLine reads one line from r without buffering past it, so stdin can hold
// several values (a link, then a password) or a value followed by data.
func readLine(r io.Reader, max int) (string, error) {
	var b []byte
	var one [1]byte
	for {
		n, err := r.Read(one[:])
		if n == 1 {
			if one[0] == '\n' {
				break
			}
			if len(b) >= max {
				return "", fmt.Errorf("line is longer than %d bytes", max)
			}
			b = append(b, one[0])
			continue
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return strings.TrimRight(string(b), "\r"), nil
}

// sameOrigin reports whether a and b have the same scheme and host[:port].
func sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && ua.Host != "" && strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

// chooseToken decides which API token goes to target. A token from the
// environment or config file is only sent to the server it was configured
// for; one given with --api-token goes where the user said, with a warning
// if that is not the configured server.
func chooseToken(e env, cfg fileConfig, flagToken, target string) string {
	configured := pick(e.getenv("HUSH_API"), cfg.API, e.getenv("HUSH_URL"), cfg.URL)
	if flagToken != "" {
		outln(e.stderr, "hush-cli: warning: --api-token on the command line is visible to other local users and in shell history; prefer HUSH_API_TOKEN or the config file")
		if configured != "" && !sameOrigin(target, configured) {
			outf(e.stderr, "hush-cli: warning: sending the --api-token to %s, which is not the configured server %s\n", redactURL(originOf(target)), redactURL(originOf(configured)))
		}
		return flagToken
	}
	t := pick(e.getenv("HUSH_API_TOKEN"), cfg.APIToken)
	if t == "" {
		return ""
	}
	if configured != "" && sameOrigin(target, configured) {
		return t
	}
	where := "no server is configured for it"
	if configured != "" {
		where = "it is configured for " + redactURL(originOf(configured))
	}
	outf(e.stderr, "hush-cli: note: not sending your API token to %s (%s)\n", redactURL(originOf(target)), where)
	return ""
}

func originOf(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return s
	}
	return u.Scheme + "://" + u.Host
}
