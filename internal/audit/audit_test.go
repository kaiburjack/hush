package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/events"
)

func sample() events.Event {
	return events.Event{Time: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC), Type: events.SecretViewed,
		Actor: "anonymous", IP: "203.0.113.7", UserAgent: "UA/1", SecretID: "sid",
		Details: map[string]any{"oneTime": true}}
}

func TestLineFormat(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	New(&buf, true).Handle(context.Background(), sample())
	line := buf.String()
	if !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 {
		t.Fatalf("not one NDJSON line: %q", line)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"time": "2026-12-05T12:00:00Z", "event": "secret.viewed", "actor": "anonymous",
		"ip": "203.0.113.7", "userAgent": "UA/1", "secretFingerprint": events.Fingerprint("sid")}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %v", k, m[k], v)
		}
	}
	for _, k := range []string{"requestFingerprint", "secretId", "requestId"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s should be omitted", k)
		}
	}
	if strings.Contains(line, `"sid"`) {
		t.Error("raw secret ID in audit line")
	}
}

// L8 + audit size bounds: raw IDs never appear, IDs in paths are
// fingerprinted, and attacker-controlled strings are clipped to 256 bytes.
func TestAuditLineIsSanitized(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	id, rid := "AbCdEfGhIjKlMnOpQrStUv", "RqRqRqRqRqRqRqRqRqRqRq"
	New(&buf, true).Handle(context.Background(), events.Event{Type: events.AccessDenied, SecretID: id, RequestID: rid,
		UserAgent: strings.Repeat("U", 700_000),
		Details:   map[string]any{"path": "/api/secrets/" + id + "/open" + strings.Repeat("x", 1000), "error": strings.Repeat("e", 5000)}})
	line := buf.String()
	if strings.Contains(line, id) || strings.Contains(line, rid) {
		t.Fatalf("raw ID in audit line: %s", line)
	}
	if len(line) > 2048 {
		t.Fatalf("audit line is %d bytes", len(line))
	}
	var m struct {
		UserAgent string         `json:"userAgent"`
		Details   map[string]any `json:"details"`
		SecretFP  string         `json:"secretFingerprint"`
		RequestFP string         `json:"requestFingerprint"`
	}
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.UserAgent) != 256+len("…") || !strings.HasSuffix(m.UserAgent, "…") {
		t.Errorf("userAgent not clipped: %d bytes", len(m.UserAgent))
	}
	if e, _ := m.Details["error"].(string); !strings.HasSuffix(e, "…") || len(e) > 260 {
		t.Errorf("error detail not clipped: %d bytes", len(e))
	}
	if p, _ := m.Details["path"].(string); !strings.HasPrefix(p, "/api/secrets/~"+events.Fingerprint(id)+"/open") || len(p) > 260 {
		t.Errorf("path = %q", p)
	}
	if m.SecretFP != events.Fingerprint(id) || m.RequestFP != events.Fingerprint(rid) || len(m.SecretFP) != 12 {
		t.Errorf("fingerprints %q %q", m.SecretFP, m.RequestFP)
	}
}

func TestLogIPFalseDropsIP(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	New(&buf, false).Handle(context.Background(), sample())
	if strings.Contains(buf.String(), "203.0.113.7") || strings.Contains(buf.String(), `"ip"`) {
		t.Fatalf("IP logged: %s", buf.String())
	}
}

func TestConcurrentWritesStayLineAtomic(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	l := New(&buf, true)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); l.Handle(context.Background(), sample()) }()
	}
	wg.Wait()
	sc := bufio.NewScanner(&buf)
	n := 0
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("interleaved line %q", sc.Text())
		}
		n++
	}
	if n != 50 {
		t.Fatalf("lines = %d", n)
	}
}

func TestOpenFileAppends(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "audit.ndjson")
	for i := 0; i < 2; i++ {
		l, err := Open(p, true)
		if err != nil {
			t.Fatal(err)
		}
		l.Handle(context.Background(), sample())
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Clean(p))
	if strings.Count(string(b), "\n") != 2 {
		t.Fatalf("not appended: %q", b)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("audit log perms %v", st.Mode().Perm())
	}
}

func TestOpenStdStreamsAndErrors(t *testing.T) {
	t.Parallel()

	for _, out := range []string{"", "stdout", "stderr"} {
		l, err := Open(out, true)
		if err != nil || l.Close() != nil {
			t.Fatalf("%q: %v", out, err)
		}
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing-dir", "x.log"), true); err == nil {
		t.Fatal("opening a file in a missing directory should fail")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestWriteAndMarshalErrorsDoNotPanic(t *testing.T) {
	t.Parallel()

	l := New(failWriter{}, true)
	l.Handle(context.Background(), sample())
	e := sample()
	e.Details = map[string]any{"bad": make(chan int)} // not JSON-encodable
	New(&bytes.Buffer{}, true).Handle(context.Background(), e)
}

// review5 L6: every audit line carries the schema version and the
// documented field names (fingerprints, never raw IDs).
func TestAuditLineSchemaVersion(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	l := New(&buf, true)
	l.Handle(context.Background(), events.Event{Type: events.SecretCreated, Actor: "a@b.c", SecretID: "RAWSECRETID123", RequestID: "RAWREQUESTID12"})
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["v"] != float64(SchemaVersion) || m["event"] != "secret.created" || m["secretFingerprint"] == nil || m["requestFingerprint"] == nil {
		t.Fatalf("line: %s", buf.String())
	}
	if !strings.HasPrefix(buf.String(), `{"v":1,`) || strings.Contains(buf.String(), "RAW") {
		t.Fatalf("line: %s", buf.String())
	}
}
