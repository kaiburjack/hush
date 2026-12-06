// Package logging builds the process's operational logger (log/slog) and
// small helpers shared by the server and its backends: request IDs carried
// in contexts, UTC timestamps, text or JSON output, and a sampler that
// collapses repeated error lines during an outage.
package logging

import (
	"context"
	"io"
	"log"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Formats accepted by log_format.
const (
	FormatText = "text"
	FormatJSON = "json"
)

// New returns a logger writing format ("text" or "json") to w at level.
// Timestamps are UTC (like the audit log and webhooks), and a record logged
// with a context that carries a request ID gets a request_id attribute.
func New(w io.Writer, format string, level slog.Leveler) *slog.Logger {
	opts := &slog.HandlerOptions{Level: level, ReplaceAttr: utcTime}
	var h slog.Handler
	if format == FormatJSON {
		h = slog.NewJSONHandler(w, opts)
	} else {
		h = slog.NewTextHandler(w, opts)
	}
	return slog.New(contextHandler{h})
}

func utcTime(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 && a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
		a.Value = slog.TimeValue(a.Value.Time().UTC())
	}
	return a
}

// ---- request IDs ----

type requestIDKey struct{}

// WithRequestID returns ctx carrying the request ID id.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestID returns the request ID carried by ctx, or "".
func RequestID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// contextHandler adds the context's request ID to every record.
type contextHandler struct{ slog.Handler }

func (h contextHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := RequestID(ctx); id != "" {
		r.AddAttrs(slog.String("request_id", id))
	}
	return h.Handler.Handle(ctx, r)
}

func (h contextHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return contextHandler{h.Handler.WithAttrs(as)}
}

func (h contextHandler) WithGroup(name string) slog.Handler {
	return contextHandler{h.Handler.WithGroup(name)}
}

// ---- sampling ----

// Sampler lets one line through per interval and counts the ones it held
// back, so an outage logs one line (plus a count) per interval instead of
// one per request. The zero value uses DefaultInterval.
type Sampler struct {
	Interval time.Duration

	mu         sync.Mutex
	last       time.Time
	suppressed int
}

// DefaultInterval is a Sampler's interval when none is set.
const DefaultInterval = time.Minute

// Allow reports whether a line may be logged now and, if so, how many were
// suppressed since the last one.
func (s *Sampler) Allow(now time.Time) (bool, int) {
	iv := s.Interval
	if iv <= 0 {
		iv = DefaultInterval
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.last.IsZero() && now.Sub(s.last) < iv {
		s.suppressed++
		return false, 0
	}
	n := s.suppressed
	s.last, s.suppressed = now, 0
	return true, n
}

// ---- net/http ErrorLog ----

// HTTPErrorLog returns a *log.Logger for http.Server.ErrorLog. Listener
// failures ("http: Accept error", e.g. EMFILE) are logged at Warn; per-
// connection noise (TLS handshake errors from scanners, bad requests) stays
// at Debug.
func HTTPErrorLog() *log.Logger {
	return log.New(httpErrorWriter{}, "", 0)
}

type httpErrorWriter struct{}

func (httpErrorWriter) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\n")
	level := slog.LevelDebug
	if strings.Contains(msg, "Accept error") {
		level = slog.LevelWarn
	}
	slog.Default().Log(context.Background(), level, "http server", "detail", msg)
	return len(p), nil
}
