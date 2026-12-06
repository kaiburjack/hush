package store

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/logging"
)

// review6 L7: a full SQLite disk answers ErrStorageFull (507), not a
// retryable outage. max_page_count simulates the full disk.
func TestSQLiteFullIsStorageFull(t *testing.T) {
	t.Parallel()

	s, err := OpenSQLite(filepath.Join(t.TempDir(), "full.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	var pages int
	if err := s.db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA max_page_count = "+strconv.Itoa(pages+2)); err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("x"), 64<<10)
	var last error
	for i := range 20 {
		last = s.Create(ctx, Record{Kind: KindSecret, ID: "id" + strconv.Itoa(i), Data: big, ExpiresAt: time.Now().Add(time.Hour)})
		if last != nil {
			break
		}
	}
	if !errors.Is(last, ErrStorageFull) {
		t.Fatalf("want ErrStorageFull, got %v", last)
	}
}

// review5 L1: go-redis's internal messages go to slog (level, format, UTC)
// instead of raw stderr, sampled per interval.
func TestRedisLoggerSampledToSlog(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	l := redisLogger{s: &logging.Sampler{Interval: time.Hour}, log: slog.New(slog.NewTextHandler(&buf, nil))}
	for range 50 {
		l.Printf(context.Background(), "redis: connection pool: failed to dial after %d attempts: %s", 5, "connection refused")
	}
	out := buf.String()
	if n := strings.Count(out, "redis client"); n != 1 {
		t.Fatalf("want 1 sampled line, got %d:\n%s", n, out)
	}
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "failed to dial after 5 attempts") {
		t.Fatalf("line: %s", out)
	}
	InstallRedisLogger() // idempotent
	InstallRedisLogger()
}
