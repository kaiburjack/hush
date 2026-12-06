package server

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

// waitFor polls cond until it holds or 5 s pass.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// files.sweep only gates the file sweep (leftover files). Record expiry,
// the deletion of an expiring secret's file, and quota release run either
// way; with the sweep on, a leftover file is removed at startup.
func TestFileSweepSwitch(t *testing.T) {
	t.Parallel()

	for _, sweep := range []bool{false, true} {
		t.Run(map[bool]string{false: "off", true: "on"}[sweep], func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, func(c *config.Config) {
				c.Files.Sweep = sweep
				c.Limits.MaxTotalBytes = 1 << 30
			})
			ctx := context.Background()
			// A leftover: its secret is long gone (a delete that failed).
			if err := e.blobs.Put(ctx, "leftover-file-1", bytes.NewReader([]byte("ciphertext")), 10, time.Now().Add(-3*time.Hour)); err != nil {
				t.Fatal(err)
			}
			payload := []byte("0123456789abcdef-encrypted-bytes")
			c := uploadFlow(t, e, false, payload)
			if n, err := e.srv.totalCounter(ctx); err != nil || n == 0 {
				t.Fatalf("total bytes before expiry: %d %v", n, err)
			}
			expireNow(t, e, store.KindSecret, c.ID)

			runCtx, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() { e.srv.RunSweeper(runCtx, 10*time.Millisecond); close(done) }()
			waitFor(t, "the expiry", func() bool {
				return e.count(events.SecretDeleted, func(ev events.Event) bool { return ev.SecretFingerprint == events.Fingerprint(c.ID) }) == 1
			})
			waitFor(t, "the quota release", func() bool { n, _ := e.srv.totalCounter(ctx); return n == 0 })
			if sweep {
				waitFor(t, "the leftover's removal", func() bool { _, _, err := e.blobs.Get(ctx, "leftover-file-1"); return err != nil })
			}
			cancel()
			<-done
			if _, _, err := e.blobs.Get(ctx, c.ID); err == nil {
				t.Error("an expired secret's file was kept")
			}
			if _, _, err := e.blobs.Get(ctx, "leftover-file-1"); (err == nil) != !sweep {
				t.Errorf("sweep=%v: leftover file present=%v", sweep, err == nil)
			}
		})
	}
}

// The file sweep runs every files.sweep_interval, not on every record pass.
func TestFileSweepInterval(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Files.SweepInterval = config.Duration(time.Hour) })
	ctx := context.Background()
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { e.srv.RunSweeper(runCtx, 5*time.Millisecond); close(done) }()
	time.Sleep(50 * time.Millisecond) // the startup sweep has run by now
	// Planted after the startup sweep: kept until the next interval.
	if err := e.blobs.Put(ctx, "leftover-file-2", bytes.NewReader([]byte("ciphertext")), 10, time.Now().Add(-3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	if _, _, err := e.blobs.Get(ctx, "leftover-file-2"); err != nil {
		t.Fatal("file sweep ran before files.sweep_interval passed")
	}
}
