package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

func TestOpenStore(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	cases := map[string]config.Database{
		"memory":                    {Driver: "memory"},
		"sqlite":                    {Driver: "sqlite", Path: filepath.Join(t.TempDir(), "h.db")},
		"sqlite in a new directory": {Driver: "sqlite", Path: filepath.Join(t.TempDir(), "data", "h.db")},
		"redis":                     {Driver: "redis", URL: "redis://" + mr.Addr(), Prefix: "t:"},
	}
	for name, c := range cases {
		st, err := openStore(c)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := st.Ping(context.Background()); err != nil {
			t.Fatalf("%s ping: %v", name, err)
		}
		_ = st.Close()
	}
	// A missing directory is created (the default data/hush.db); one that
	// cannot be (a file in the way) is an error.
	notDir := filepath.Join(t.TempDir(), "file")
	writeTestFile(t, notDir, nil)
	for name, c := range map[string]config.Database{
		"unknown":   {Driver: "mysql"},
		"bad redis": {Driver: "redis", URL: "not-a-url"},
		"bad path":  {Driver: "sqlite", Path: filepath.Join(notDir, "dir", "h.db")},
	} {
		if st, err := openStore(c); err == nil {
			_ = st.Close()
			t.Errorf("%s accepted", name)
		}
	}
}

// R6: openStore passes username, password and conn_max_idle_time through
// OpenRedisWith.
func TestOpenStoreRedisCredentials(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	mr.RequireUserAuth("hush", "s3cr3t-pass")
	ok := config.Database{Driver: "redis", URL: "redis://" + mr.Addr(), Prefix: "t:", Username: "hush", Password: "s3cr3t-pass",
		ConnMaxIdleTime: config.Duration(time.Minute)}
	st, err := openStore(ok)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	bad := ok
	bad.Password = "wrong-pass"
	if _, err := openStore(bad); err == nil || strings.Contains(err.Error(), "wrong-pass") {
		t.Fatalf("bad password: %v", err)
	}
}

// R6: network backends are retried with growing backoff until they come
// up; local ones fail at once; startup_timeout bounds it all.
func TestRetryStartup(t *testing.T) {
	t.Parallel()

	backoff := [2]time.Duration{10 * time.Millisecond, 40 * time.Millisecond}
	log := slog.Default()
	ctx := context.Background()

	var times []time.Time
	err := retryStartup(ctx, log, backoff, "x", true, func(context.Context) error {
		times = append(times, time.Now())
		if len(times) < 5 {
			return errors.New("connection refused")
		}
		return nil
	})
	if err != nil || len(times) != 5 {
		t.Fatalf("err=%v attempts=%d", err, len(times))
	}
	// Delays double (with ±25% jitter) and stop at the cap.
	if d := times[4].Sub(times[3]); d < 30*time.Millisecond || d > 200*time.Millisecond {
		t.Errorf("capped delay %s", d)
	}

	n := 0
	if rerr := retryStartup(ctx, log, backoff, "x", false, func(context.Context) error { n++; return errors.New("no") }); rerr == nil || n != 1 {
		t.Fatalf("local backend retried: %d", n)
	}

	tctx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = retryStartup(tctx, log, backoff, "x", true, func(context.Context) error { return errors.New("down") })
	if err == nil || !strings.Contains(err.Error(), "startup_timeout") || time.Since(start) > time.Second {
		t.Fatalf("timeout: %v after %s", err, time.Since(start))
	}
}

// R6: a Redis that comes up late is waited for; one that never does fails
// after startup_timeout, logging attempts without the password.
func TestStartupWaitsForRedis(t *testing.T) {
	// Not parallel: replaces the global slog default to check no package logs the password.
	backoff := [2]time.Duration{20 * time.Millisecond, 50 * time.Millisecond}
	logs := captureLogs(t)

	mr := miniredis.RunT(t)
	mr.RequireAuth("pw-in-url-123")
	cfg := testConfig(t, 5*time.Second, 0, 0)
	cfg.Database = config.Database{Driver: "redis", URL: "redis://:pw-in-url-123@" + mr.Addr(), Prefix: "t:", ConnMaxIdleTime: config.Duration(time.Minute)}
	cfg.StartupTimeout = config.Duration(10 * time.Second)
	calls := 0
	open := func(c config.Database) (store.Store, error) {
		calls++
		if calls < 3 { // "not up yet": the real error for an unreachable server
			c.URL = "redis://:pw-in-url-123@127.0.0.1:1"
		}
		return openStore(c)
	}
	r := startRun(t, cfg, runOpts{openStore: open, startupBackoff: backoff})
	r.signal()
	if code := r.wait(t, 5*time.Second); code != 0 || calls != 3 {
		t.Fatalf("exit %d after %d attempts", code, calls)
	}
	if l := logs.String(); !strings.Contains(l, "retrying") || strings.Contains(l, "pw-in-url-123") {
		t.Fatalf("attempt logs missing or leak the password:\n%s", l)
	}

	cfg.StartupTimeout = config.Duration(300 * time.Millisecond)
	cfg.Database.URL = "redis://127.0.0.1:1"
	start := time.Now()
	if code := runConfig(cfg, runOpts{openStore: openStore, sigs: make(chan os.Signal), startupBackoff: backoff}); code == 0 {
		t.Fatal("started without a database")
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("startup_timeout not honoured: %s", el)
	}
}

// R6: S3 that never answers fails startup after startup_timeout.
func TestStartupChecksBlobStore(t *testing.T) {
	t.Parallel()

	cfg := testConfig(t, 5*time.Second, 0, 0)
	cfg.StartupTimeout = config.Duration(300 * time.Millisecond)
	cfg.Files.Driver = "s3"
	cfg.Files.S3 = config.S3{Endpoint: "127.0.0.1:1", Bucket: "b"}
	start := time.Now()
	if code := runConfig(cfg, runOpts{openStore: testOpts().openStore, sigs: make(chan os.Signal)}); code == 0 {
		t.Fatal("started without object storage")
	}
	if el := time.Since(start); el > 15*time.Second {
		t.Fatalf("took %s", el)
	}
}
