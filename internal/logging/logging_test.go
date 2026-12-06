package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// review5 L2: log_format json writes one JSON object per line, with UTC
// timestamps (like the audit log and webhooks) and the request ID.
func TestJSONFormatUTCAndRequestID(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	l := New(&buf, FormatJSON, slog.LevelInfo)
	l.InfoContext(WithRequestID(context.Background(), "req-1"), "hello", "k", 1)
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("not JSON: %q", buf.String())
	}
	ts, _ := m["time"].(string)
	if !strings.HasSuffix(ts, "Z") || m["request_id"] != "req-1" || m["msg"] != "hello" {
		t.Fatalf("line: %s", buf.String())
	}
	buf.Reset()
	New(&buf, FormatText, slog.LevelInfo).With("a", "b").WithGroup("g").Info("x", "k", 2)
	if !strings.Contains(buf.String(), "Z level=INFO") || !strings.Contains(buf.String(), "g.k=2") {
		t.Fatalf("text line: %s", buf.String())
	}
}

func TestSampler(t *testing.T) {
	t.Parallel()

	s := &Sampler{Interval: time.Minute}
	now := time.Now()
	if ok, n := s.Allow(now); !ok || n != 0 {
		t.Fatal("first line must pass")
	}
	for range 5 {
		if ok, _ := s.Allow(now.Add(time.Second)); ok {
			t.Fatal("within the interval")
		}
	}
	if ok, n := s.Allow(now.Add(2 * time.Minute)); !ok || n != 5 {
		t.Fatalf("after the interval: %v %d", ok, n)
	}
}

// review5 L3: net/http's ErrorLog was pinned at Debug, hiding listener
// failures (EMFILE). Accept errors are Warn; per-connection noise is Debug.
func TestHTTPErrorLogLevels(t *testing.T) {
	// Not parallel: replaces the global slog default, which HTTPErrorLog writes to by design.
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(New(&buf, FormatText, slog.LevelInfo))
	defer slog.SetDefault(old)
	l := HTTPErrorLog()
	l.Printf("http: Accept error: accept tcp [::]:1337: accept: too many open files; retrying in 5ms")
	l.Printf("http: TLS handshake error from 192.0.2.1:5555: EOF")
	out := buf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "too many open files") {
		t.Fatalf("accept error not at warn: %s", out)
	}
	if strings.Contains(out, "TLS handshake") {
		t.Fatalf("handshake noise above debug: %s", out)
	}
}
