package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

// testNamer returns a file namer with a random key.
func testNamer(t testing.TB) *blob.Namer {
	t.Helper()
	key := make([]byte, blob.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	n, err := blob.NewNamer(key)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// storedNames lists the files directory (temp files excluded).
func storedNames(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		if !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out
}

// onlyStored returns the single stored file name.
func onlyStored(t *testing.T, dir string) string {
	t.Helper()
	ns := storedNames(t, dir)
	if len(ns) != 1 {
		t.Fatalf("stored files %v, want one", ns)
	}
	return ns[0]
}

func mtime(t *testing.T, path string) time.Time {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.ModTime()
}

// download opens a (multi-view) file secret and downloads its file.
func (e *env) download(id string) []byte {
	e.t.Helper()
	o, st := e.open(id)
	if st != 200 || o.DownloadURL == nil || o.DownloadToken == nil {
		e.t.Fatalf("open %d", st)
	}
	d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", *o.DownloadToken)
	if d.status != 200 {
		e.t.Fatalf("download %d %s", d.status, d.body)
	}
	return d.body
}

// The files directory never shows a secret ID: a file is named by a keyed
// hash, and carries its secret's expiry as its modification time.
func TestStoredFileNamesRevealNoIDs(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := []byte("0123456789abcdef-encrypted-bytes")
	c := uploadFlow(t, e, false, payload)
	dir := e.srv.cfg.Files.Dir
	name := onlyStored(t, dir)
	if strings.Contains(name, c.ID) || !strings.HasPrefix(name, "f.") || len(name) != 66 {
		t.Fatalf("stored as %q", name)
	}
	rec, err := e.st.Get(context.Background(), store.KindSecret, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if mt := mtime(t, filepath.Join(dir, name)); !mt.Equal(rec.ExpiresAt) {
		t.Fatalf("mtime %v, want the record expiry %v", mt, rec.ExpiresAt)
	}
	if got := e.download(c.ID); !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
}

// A file stored under its ID (before keyed naming) stays readable, and the
// sweep moves it to its keyed name with its record's expiry. Legacy
// orphans past the grace period are deleted; the summary log has counts
// only.
func TestLegacyFileMigration(t *testing.T) {
	// Not parallel: pins the global store.Now clock and captures the global slog default.
	logs := captureSlog(t, slog.LevelInfo)
	e := newEnv(t, nil)
	ctx := context.Background()
	dir := e.srv.cfg.Files.Dir
	payload := []byte("0123456789abcdef-encrypted-bytes")
	c := uploadFlow(t, e, false, payload)
	keyedName := onlyStored(t, dir)
	old := time.Now().Add(-2 * time.Hour)
	// The pre-upgrade layout: the file under its ID, mtime = upload time.
	if err := os.Rename(filepath.Join(dir, keyedName), filepath.Join(dir, c.ID)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dir, c.ID), old, old); err != nil {
		t.Fatal(err)
	}
	orphan, fresh := "legacyOrphan01", "legacyFresh001"
	for _, n := range []string{orphan, fresh} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("abc"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(filepath.Join(dir, orphan), old, old); err != nil {
		t.Fatal(err)
	}

	if got := e.download(c.ID); !bytes.Equal(got, payload) {
		t.Fatal("legacy file unreadable before migration")
	}
	for range 2 { // idempotent
		e.srv.SweepOrphanBlobs(ctx, time.Hour)
	}
	names := storedNames(t, dir)
	if len(names) != 2 || !contains(names, keyedName) || !contains(names, fresh) {
		t.Fatalf("after migration %v, want the keyed file and the fresh legacy file", names)
	}
	rec, err := e.st.Get(ctx, store.KindSecret, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if mt := mtime(t, filepath.Join(dir, keyedName)); !mt.Equal(rec.ExpiresAt) {
		t.Fatalf("migrated mtime %v, want %v", mt, rec.ExpiresAt)
	}
	if got := e.download(c.ID); !bytes.Equal(got, payload) {
		t.Fatal("unreadable after migration")
	}
	l := logs.String()
	if !strings.Contains(l, "blob maintenance") || !strings.Contains(l, "migrated=1") || !strings.Contains(l, "legacyOrphansDeleted=1") {
		t.Fatalf("summary missing:\n%s", l)
	}
	for _, s := range []string{c.ID, keyedName, orphan, fresh} {
		if strings.Contains(l, s) {
			t.Fatalf("log names %q:\n%s", s, l)
		}
	}
	// Expiry deletes the migrated file exactly.
	setNow(t, time.Now().Add(2*time.Hour))
	e.srv.SweepOnce(ctx)
	if names := storedNames(t, dir); len(names) != 1 || names[0] != fresh {
		t.Fatalf("after expiry %v", names)
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// Keyed files are swept by their stored expiry plus grace.
func TestKeyedOrphanSweepUsesStoredExpiry(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	ctx := context.Background()
	now := time.Now()
	put := func(id string, exp time.Time) {
		if err := e.blobs.Put(ctx, id, strings.NewReader("abc"), 3, exp); err != nil {
			t.Fatal(err)
		}
	}
	put("expiredLongAgo", now.Add(-2*time.Hour))
	put("expiredRecently", now.Add(-10*time.Minute)) // within grace
	put("stillLiveBlob1", now.Add(time.Hour))
	e.srv.SweepOrphanBlobs(ctx, time.Hour)
	for id, want := range map[string]bool{"expiredLongAgo": false, "expiredRecently": true, "stillLiveBlob1": true} {
		rc, _, err := e.blobs.Get(ctx, id)
		if (err == nil) != want {
			t.Errorf("%s: kept=%v, want %v", id, err == nil, want)
		}
		if rc != nil {
			_ = rc.Close() // read-only: Close cannot lose data
		}
	}
}

// noExpiryBlob simulates objects without (readable) expiry metadata,
// last modified at modified.
type noExpiryBlob struct {
	blob.Store
	modified time.Time
}

func (b *noExpiryBlob) Scan(ctx context.Context, stale time.Time, fn func(blob.Entry) error) error {
	return b.Store.Scan(ctx, stale, func(e blob.Entry) error {
		if e.LegacyID == "" {
			e.Expires, e.Modified = time.Time{}, b.modified
		}
		return fn(e)
	})
}

func (b *noExpiryBlob) Expiry(context.Context, blob.Entry) (time.Time, error) {
	return time.Time{}, nil
}

// Lowering limits.max_expiry never deletes live files: their stored
// expiry wins. Only a file without one falls back to its age.
func TestMaxExpiryChangeKeepsLiveFiles(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	ctx := context.Background()
	payload := []byte("0123456789abcdef-encrypted-bytes")
	c := uploadFlow(t, e, false, payload)
	e.srv.cfg.Limits.MaxExpiry = config.Duration(time.Minute)
	e.srv.SweepOrphanBlobs(ctx, 0)
	if got := e.download(c.ID); !bytes.Equal(got, payload) {
		t.Fatal("live file deleted after lowering max_expiry")
	}

	nb := &noExpiryBlob{modified: time.Now().Add(-2 * time.Hour)}
	f := newFaultEnv(t, store.NewMemory(), faultOpts{wrap: func(b blob.Store) blob.Store { nb.Store = b; return nb }})
	c2 := uploadFlow(t, f, false, payload)
	f.srv.SweepOrphanBlobs(ctx, time.Hour) // 2h old < 30 days + 1h
	if got := f.download(c2.ID); !bytes.Equal(got, payload) {
		t.Fatal("file without an expiry deleted before max_expiry")
	}
	f.srv.cfg.Limits.MaxExpiry = config.Duration(time.Minute)
	f.srv.SweepOrphanBlobs(ctx, time.Hour) // 2h old > 1m + 1h
	if n := storedNames(t, f.srv.cfg.Files.Dir); len(n) != 0 {
		t.Fatalf("file without an expiry kept past max_expiry + grace: %v", n)
	}
}
