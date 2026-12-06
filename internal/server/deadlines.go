package server

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// minTransferGrace is how long a transfer may run before its average rate
// is checked against limits.min_transfer_bytes_per_sec (the default of
// Server.minTransferGrace).
const minTransferGrace = 30 * time.Second

var errTooSlow = errors.New("transfer below the minimum rate")

func isTransfer(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/api/") && strings.HasSuffix(r.URL.Path, "/file")
}

// deadlines applies per-request I/O deadlines (http.Server only has global
// ones, which would cut off large transfers): fixed ones for API calls
// (http.api_read_timeout / api_write_timeout), progress-based ones for file
// transfers (http.transfer_idle_timeout), plus a minimum average rate.
//
// HTTP/2: a stream deadline set through http.ResponseController is a timer
// armed by the connection's serve loop, and one set on a stream the client
// has already reset (rapid reset) is never stopped: it pins the stream for
// the whole timeout (a rapid-reset flood grew the process to gigabytes).
// HTTP/2 requests use timers of our own instead, stopped when the handler
// returns; when one fires, a deadline in the past resets the stream at once
// without involving the serve loop.
func (s *Server) deadlines(next http.Handler) http.Handler {
	h := s.cfg.HTTP
	apiRead, apiWrite, idle := h.APIReadTimeout.D(), h.APIWriteTimeout.D(), h.TransferIdleTimeout.D()
	minRate := s.cfg.Limits.MinTransferBytesPerSec
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		var rd, wd deadline
		if r.ProtoMajor == 2 {
			t := &streamTimers{rc: rc}
			defer t.stop()
			rd, wd = t.read(), t.write()
		} else {
			rd, wd = connDeadline{rc.SetReadDeadline}, connDeadline{rc.SetWriteDeadline}
		}
		if !isTransfer(r) {
			rd.extend(apiRead)
			wd.extend(apiWrite)
			next.ServeHTTP(w, r)
			return
		}
		rd.extend(idle)
		wd.extend(idle)
		m := &rateMeter{start: time.Now(), min: minRate, grace: s.minTransferGrace}
		// Progress in either direction extends both deadlines: an upload
		// writes nothing until it has read the whole body (its answer must
		// not find a write deadline that expired meanwhile), and a download
		// reads nothing while it writes.
		if r.Body != nil {
			r.Body = &progressBody{ReadCloser: r.Body, d: rd, other: wd, idle: idle, m: m}
		}
		next.ServeHTTP(&progressWriter{ResponseWriter: w, d: wd, other: rd, idle: idle, m: m}, r)
	})
}

// deadline is a read or write deadline of one request.
type deadline interface {
	extend(d time.Duration) // expire d from now
	expire()                // expire now
}

// connDeadline sets the connection's deadline (HTTP/1.x).
type connDeadline struct{ set func(time.Time) error }

func (c connDeadline) extend(d time.Duration) { _ = c.set(time.Now().Add(d)) } // best effort: an unsupported writer just has no deadline
func (c connDeadline) expire()                { _ = c.set(time.Now()) }

// pastDeadline expires a deadline at once (no timer).
var pastDeadline = time.Unix(1, 0)

// streamTimers are an HTTP/2 stream's deadlines as our own timers. mu
// orders the timers' callbacks against stop: none touches the
// ResponseController once the handler has returned (the stream's writer is
// gone then).
type streamTimers struct {
	rc     *http.ResponseController
	mu     sync.Mutex
	done   bool
	rt, wt *time.Timer
}

type streamDeadline struct {
	t     *streamTimers
	timer **time.Timer
	set   func(time.Time) error
}

func (t *streamTimers) read() deadline {
	return streamDeadline{t: t, timer: &t.rt, set: t.rc.SetReadDeadline}
}

func (t *streamTimers) write() deadline {
	return streamDeadline{t: t, timer: &t.wt, set: t.rc.SetWriteDeadline}
}

func (d streamDeadline) extend(after time.Duration) {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	if d.t.done {
		return
	}
	if *d.timer == nil {
		*d.timer = time.AfterFunc(after, d.expire)
		return
	}
	(*d.timer).Reset(after)
}

func (d streamDeadline) expire() {
	d.t.mu.Lock()
	defer d.t.mu.Unlock()
	if !d.t.done {
		_ = d.set(pastDeadline) // a past deadline resets the stream at once
	}
}

// stop ends the timers when the handler returns.
func (t *streamTimers) stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.done = true
	for _, tm := range []*time.Timer{t.rt, t.wt} {
		if tm != nil {
			tm.Stop()
		}
	}
}

// rateMeter enforces the minimum average transfer rate after the grace period.
type rateMeter struct {
	start time.Time
	grace time.Duration // no rate check before this
	min   int64
	n     int64
}

func (m *rateMeter) add(n int) error {
	m.n += int64(n)
	if m.min <= 0 {
		return nil
	}
	el := time.Since(m.start)
	if el < m.grace {
		return nil
	}
	if float64(m.n)/el.Seconds() < float64(m.min) {
		return errTooSlow
	}
	return nil
}

type progressBody struct {
	io.ReadCloser
	d, other deadline // the read deadline, and the write deadline
	idle     time.Duration
	m        *rateMeter
}

func (b *progressBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.d.extend(b.idle)
		b.other.extend(b.idle)
	}
	if rerr := b.m.add(n); rerr != nil && err == nil {
		b.d.expire() // drop the slow client
		return n, rerr
	}
	return n, err
}

type progressWriter struct {
	http.ResponseWriter
	d, other deadline // the write deadline, and the read deadline
	idle     time.Duration
	m        *rateMeter
}

func (w *progressWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if n > 0 {
		w.d.extend(w.idle)
		w.other.extend(w.idle)
	}
	if rerr := w.m.add(n); rerr != nil && err == nil {
		w.d.expire() // cut the slow client
		return n, rerr
	}
	return n, err
}

func (w *progressWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
