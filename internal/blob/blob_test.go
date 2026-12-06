package blob

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var ctx = context.Background()

// testNamer returns a Namer with a fixed key derived from seed.
func testNamer(t testing.TB, seed byte) *Namer {
	t.Helper()
	n, err := NewNamer(bytes.Repeat([]byte{seed}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func newDisk(t *testing.T) (*Disk, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "files")
	d, err := NewDisk(dir, testNamer(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(dir)
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("dir perms %v", st.Mode().Perm())
	}
	return d, dir
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func readAll(t *testing.T, s Store, id string) string {
	t.Helper()
	rc, size, err := s.Get(ctx, id)
	if err != nil {
		t.Fatalf("get %s: %v", id, err)
	}
	b, _ := io.ReadAll(rc)
	if err := rc.Close(); err != nil {
		t.Fatal(err)
	}
	if int64(len(b)) != size {
		t.Fatalf("size %d, read %d", size, len(b))
	}
	return string(b)
}

func scanAll(t *testing.T, s Store) []Entry {
	t.Helper()
	var out []Entry
	if err := s.Scan(ctx, time.Time{}, func(e Entry) error { out = append(out, e); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

// conformance runs against any Store implementation; names lists the
// stored names (directory entries or object keys without the prefix).
func conformance(t *testing.T, k *keyed, names func() []string) {
	var s Store = k
	data := []byte("encrypted-bytes-0123456789")
	id := "blobID_123-abc"
	exp := time.Now().Add(48 * time.Hour).Truncate(time.Second)

	if _, _, err := s.Get(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get missing: %v", err)
	}
	if err := s.Delete(ctx, id); err != nil {
		t.Fatalf("delete missing should be a no-op: %v", err)
	}
	if err := s.Put(ctx, id, bytes.NewReader(data), int64(len(data)), time.Time{}); err == nil {
		t.Fatal("put without an expiry accepted")
	}
	if err := s.Put(ctx, id, bytes.NewReader(data), int64(len(data)), exp); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, s, id); got != string(data) {
		t.Fatalf("roundtrip: %q", got)
	}
	// The file is stored under its keyed name only: no ID in the listing.
	if ns := names(); len(ns) != 1 || ns[0] != k.n.Name(id) || strings.Contains(ns[0], id) {
		t.Fatalf("stored names %v", ns)
	}

	// Overwrite with exact size works.
	if err := s.Put(ctx, id, bytes.NewReader([]byte("x")), 1, exp); err != nil {
		t.Fatal(err)
	}

	es := scanAll(t, s)
	if len(es) != 1 || es[0].LegacyID != "" || es[0].Size != 1 {
		t.Fatalf("scan %+v", es)
	}
	if got, err := s.Expiry(ctx, es[0]); err != nil || !got.Equal(exp) {
		t.Fatalf("stored expiry %v (%v), want %v", got, err, exp)
	}
	stop := errors.New("stop")
	if err := s.Scan(ctx, time.Time{}, func(Entry) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("callback error not propagated: %v", err)
	}

	if err := s.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Get(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get after delete: %v", err)
	}
	if ns := names(); len(ns) != 0 {
		t.Fatalf("left behind: %v", ns)
	}

	// Empty blob.
	if err := s.Put(ctx, "emptyblob1", bytes.NewReader(nil), 0, exp); err != nil {
		t.Fatal(err)
	}
	erc, esize, eerr := s.Get(ctx, "emptyblob1")
	if eerr != nil || esize != 0 {
		t.Fatalf("empty: %d %v", esize, eerr)
	}
	if err := erc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "emptyblob1"); err != nil {
		t.Fatal(err)
	}

	// A file stored before keyed naming (under its ID) stays readable,
	// is listed as legacy, and Migrate moves it to its keyed name.
	legacy := "legacyID_0001"
	if err := k.b.put(ctx, legacy, strings.NewReader("old"), 3, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, s, legacy); got != "old" {
		t.Fatalf("legacy read: %q", got)
	}
	es = scanAll(t, s)
	if len(es) != 1 || es[0].LegacyID != legacy || es[0].Modified.IsZero() {
		t.Fatalf("legacy scan %+v", es)
	}
	if err := s.Migrate(ctx, es[0], exp, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx, es[0], exp, nil); err != nil { // idempotent: already moved
		t.Fatalf("second migrate: %v", err)
	}
	if ns := names(); len(ns) != 1 || ns[0] != k.n.Name(legacy) {
		t.Fatalf("after migration: %v", ns)
	}
	if got := readAll(t, s, legacy); got != "old" {
		t.Fatalf("migrated read: %q", got)
	}
	es = scanAll(t, s)
	if got, err := s.Expiry(ctx, es[0]); len(es) != 1 || es[0].LegacyID != "" || err != nil || !got.Equal(exp) {
		t.Fatalf("migrated entry %+v expiry %v %v", es, got, err)
	}
	if err := s.Migrate(ctx, es[0], exp, nil); err == nil {
		t.Fatal("migrate of a keyed file accepted")
	}
	// Delete removes both names (a migration copy in flight).
	if err := k.b.put(ctx, legacy, strings.NewReader("old"), 3, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	if ns := names(); len(ns) != 0 {
		t.Fatalf("delete left %v", ns)
	}
	// Remove deletes a scanned file.
	if err := k.b.put(ctx, legacy, strings.NewReader("old"), 3, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(ctx, scanAll(t, s)[0]); err != nil {
		t.Fatal(err)
	}
	if ns := names(); len(ns) != 0 {
		t.Fatalf("remove left %v", ns)
	}
	// The record was deleted while the file was being moved (S3: its Delete
	// ran during CopyObject, before the keyed copy existed): the keyed copy
	// is removed again instead of outliving its record.
	if err := k.b.put(ctx, legacy, strings.NewReader("old"), 3, time.Now()); err != nil {
		t.Fatal(err)
	}
	asked := false
	if err := s.Migrate(ctx, scanAll(t, s)[0], exp, func(context.Context) bool { asked = true; return true }); err != nil {
		t.Fatal(err)
	}
	if ns := names(); !asked || len(ns) != 0 {
		t.Fatalf("migration of a deleted record left %v (asked %v)", ns, asked)
	}
	// Still live: the keyed copy stays.
	if err := k.b.put(ctx, legacy, strings.NewReader("old"), 3, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx, scanAll(t, s)[0], exp, func(context.Context) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if ns := names(); len(ns) != 1 || ns[0] != k.n.Name(legacy) {
		t.Fatalf("live migration: %v", ns)
	}
}

func TestDiskConformance(t *testing.T) {
	t.Parallel()

	d, dir := newDisk(t)
	conformance(t, &d.keyed, func() []string {
		var out []string
		for _, n := range dirNames(t, dir) {
			if !strings.HasPrefix(n, ".") {
				out = append(out, n)
			}
		}
		return out
	})
}

// A keyed file's modification time holds its expiry, set before the file
// appears under its name.
func TestDiskStoresExpiryAsMtime(t *testing.T) {
	t.Parallel()

	d, dir := newDisk(t)
	exp := time.Now().Add(72 * time.Hour).Truncate(time.Second)
	if err := d.Put(ctx, "mtimeID_1", strings.NewReader("abc"), 3, exp); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, d.n.Name("mtimeID_1")))
	if err != nil {
		t.Fatal(err)
	}
	if !st.ModTime().Equal(exp) {
		t.Fatalf("mtime %v, want %v", st.ModTime(), exp)
	}
	es := scanAll(t, d)
	if len(es) != 1 || !es[0].Expires.Equal(exp) || !es[0].Modified.IsZero() {
		t.Fatalf("scan %+v", es)
	}
}

func TestNamer(t *testing.T) {
	t.Parallel()

	a, b := testNamer(t, 1), testNamer(t, 2)
	ids := []string{"abcdefgh", "blobID_123-abc", strings.Repeat("Z", 64)}
	seen := map[string]bool{}
	for _, id := range ids {
		n := a.Name(id)
		if n != a.Name(id) || n != testNamer(t, 1).Name(id) {
			t.Fatal("name not deterministic for one key")
		}
		if n == b.Name(id) {
			t.Fatal("two keys give the same name")
		}
		if !isKeyedName(n) || len(n) != 66 || !strings.HasPrefix(n, "f.") || strings.Contains(n, id) {
			t.Fatalf("name %q for %q", n, id)
		}
		if checkID(n) == nil {
			t.Fatal("a keyed name passes checkID: it could collide with a legacy name")
		}
		if seen[n] {
			t.Fatal("two IDs share a name")
		}
		seen[n] = true
	}
	// Known answer: "f." + hex(HMAC-SHA256(key, "hush-blob-v1\x00" + id)).
	m := hmac.New(sha256.New, bytes.Repeat([]byte{1}, KeySize))
	m.Write([]byte("hush-blob-v1\x00abcdefgh"))
	if want := "f." + hex.EncodeToString(m.Sum(nil)); a.Name("abcdefgh") != want {
		t.Fatalf("name %s, want %s", a.Name("abcdefgh"), want)
	}
	for _, bad := range [][]byte{nil, make([]byte, 16), make([]byte, 33)} {
		if _, err := NewNamer(bad); err == nil {
			t.Fatalf("key of %d bytes accepted", len(bad))
		}
	}
	for _, s := range []string{"f." + strings.Repeat("A", 64), "f." + strings.Repeat("a", 63), "g." + strings.Repeat("a", 64), "abcdefgh"} {
		if isKeyedName(s) {
			t.Fatalf("%q taken for a keyed name", s)
		}
	}
}

// Errors never carry a stored name (paths and URLs are scrubbed), but
// keep their chain for errors.Is.
func TestErrorsHideNames(t *testing.T) {
	t.Parallel()

	d, dir := newDisk(t)
	if err := os.Mkdir(filepath.Join(dir, d.n.Name("dirInTheWay")), 0o700); err != nil {
		t.Fatal(err)
	}
	err := d.Put(ctx, "dirInTheWay", strings.NewReader("x"), 1, time.Now().Add(time.Hour))
	if err == nil {
		t.Fatal("rename onto a directory succeeded")
	}
	if strings.Contains(err.Error(), d.n.Name("dirInTheWay")) || !strings.Contains(err.Error(), "<file>") {
		t.Fatalf("error text %q", err)
	}
	var pe *os.LinkError
	if !errors.As(err, &pe) {
		t.Fatalf("chain lost: %T", err)
	}
}

func TestNoNamerOnlyChecks(t *testing.T) {
	t.Parallel()

	d, err := NewDisk(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.Put(ctx, "abcdefgh", strings.NewReader("x"), 1, time.Now()); !errors.Is(err, errNoNamer) {
		t.Fatalf("put without a namer: %v", err)
	}
}

func TestInvalidIDs(t *testing.T) {
	t.Parallel()

	d, dir := newDisk(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), "outside"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := []string{"", "short", "../outside", "..%2Foutside", "a/b/c/d/e/f/g", "with space1", "dot.dot.dot", "\x00abcdefgh", strings.Repeat("a", 65), "../../etc/passwd", ".upload-123456"}
	for _, id := range bad {
		if err := d.Put(ctx, id, bytes.NewReader([]byte("x")), 1, time.Now().Add(time.Hour)); err == nil {
			t.Errorf("Put(%q) accepted", id)
		}
		if _, _, err := d.Get(ctx, id); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%q) = %v, want validation error", id, err)
		}
		if err := d.Delete(ctx, id); err == nil {
			t.Errorf("Delete(%q) accepted", id)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(filepath.Dir(dir), "outside")); string(b) != "secret" {
		t.Fatal("file outside the blob dir was touched")
	}
	for _, id := range []string{"abcdefgh", strings.Repeat("Z", 64), "A-b_C-d_"} {
		if err := checkID(id); err != nil {
			t.Errorf("valid id %q rejected", id)
		}
	}
}

func TestDiskPutExactSize(t *testing.T) {
	t.Parallel()

	d, dir := newDisk(t)
	cases := []struct {
		name    string
		data    string
		size    int64
		wantErr bool
	}{
		{"exact", "hello", 5, false},
		{"short", "hell", 5, true},
		{"long", "hello!", 5, true},
		{"zero declared but data", "x", 0, true},
	}
	t.Cleanup(func() { // after the (parallel) subtests
		for _, n := range dirNames(t, dir) {
			if strings.HasPrefix(n, ".upload-") {
				t.Fatalf("temp file left behind: %s", n)
			}
		}
	})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			id := "exact-" + strings.ReplaceAll(c.name, " ", "-")
			err := d.Put(ctx, id, strings.NewReader(c.data), c.size, time.Now().Add(time.Hour))
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v", err)
			}
			_, _, gerr := d.Get(ctx, id)
			if c.wantErr && !errors.Is(gerr, ErrNotFound) {
				t.Fatalf("failed Put left a blob behind: %v", gerr)
			}
		})
	}
}

func TestDiskFailedPutKeepsPreviousAndNoTemp(t *testing.T) {
	t.Parallel()

	d, dir := newDisk(t)
	if err := d.Put(ctx, "keepme12", strings.NewReader("old"), 3, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	err := d.Put(ctx, "keepme12", io.MultiReader(strings.NewReader("new"), iotest.ErrReader(errors.New("connection reset"))), 7, time.Now().Add(time.Hour))
	if err == nil {
		t.Fatal("reader error not reported")
	}
	rc, _, err := d.Get(ctx, "keepme12")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	if err := rc.Close(); err != nil {
		t.Fatal(err)
	}
	if string(b) != "old" {
		t.Fatalf("failed overwrite clobbered blob: %q", b)
	}
	if names := dirNames(t, dir); len(names) != 1 {
		t.Fatalf("dir contents %v", names)
	}
}

func TestDiskScanSkipsAndCleans(t *testing.T) {
	t.Parallel()

	d, dir := newDisk(t)
	old := time.Now().Add(-2 * time.Hour)
	write := func(name string, mt time.Time) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	keyedName := d.n.Name("keyedblob1")
	write("oldblob1", old)
	write(keyedName, old)
	write(".upload-old", old)
	write(".upload-new", time.Now())
	write("not.an.id", old)
	write("f.notHex", old)
	write("README", old) // too short to be an id
	if err := os.Mkdir(filepath.Join(dir, "subdirectory1"), 0o700); err != nil {
		t.Fatal(err)
	}

	var legacy, keyedSeen []string
	if err := d.Scan(ctx, time.Now().Add(-time.Hour), func(e Entry) error {
		if e.LegacyID != "" {
			legacy = append(legacy, e.LegacyID)
		} else {
			keyedSeen = append(keyedSeen, e.name)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(legacy, []string{"oldblob1"}) || !slices.Equal(keyedSeen, []string{keyedName}) {
		t.Fatalf("scanned legacy %v keyed %v", legacy, keyedSeen)
	}
	names := dirNames(t, dir)
	if slices.Contains(names, ".upload-old") {
		t.Fatal("stale temp upload not cleaned")
	}
	if !slices.Contains(names, ".upload-new") {
		t.Fatal("in-flight temp upload removed")
	}
	if !slices.Contains(names, "not.an.id") || !slices.Contains(names, "README") || !slices.Contains(names, "f.notHex") {
		t.Fatal("unrelated files must be left alone")
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := d.Scan(cctx, time.Now(), func(Entry) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled scan: %v", err)
	}
}

func TestDiskScanMissingDir(t *testing.T) {
	t.Parallel()

	d, dir := newDisk(t)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := d.Scan(ctx, time.Now(), func(Entry) error { return nil }); err == nil {
		t.Fatal("expected error for missing dir")
	}
}

func TestNewDriverSelection(t *testing.T) {
	t.Parallel()

	if _, err := New(configFiles("nope", ""), nil); err == nil {
		t.Fatal("unknown driver accepted")
	}
	s, err := New(configFiles("disk", t.TempDir()), testNamer(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.(*Disk); !ok {
		t.Fatalf("got %T", s)
	}
}

// A stored file's rename is made durable before Put returns (the upload is
// then answered and its secret becomes ready): the directory is fsynced
// after the rename, and a failed fsync fails the Put. The same for a
// migration's rename.
func TestDiskSyncsDirAfterRename(t *testing.T) {
	t.Parallel()

	d, dir := newDisk(t)
	fs, ok := d.b.(*diskFS)
	if !ok {
		t.Fatalf("backend %T", d.b)
	}
	var synced []string // the directory's names at each sync
	fs.syncDir = func(got string) error {
		if got != dir {
			t.Errorf("synced %q, want %q", got, dir)
		}
		synced = append(synced, strings.Join(dirNames(t, dir), ","))
		return nil
	}
	if err := d.Put(ctx, "durable1", strings.NewReader("abc"), 3, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	name := d.n.Name("durable1")
	if len(synced) != 1 || synced[0] != name {
		t.Fatalf("syncs %v, want one after the rename to %s", synced, name)
	}

	// Migration: a legacy-named file moved to its keyed name.
	if err := os.WriteFile(filepath.Join(dir, "legacy12"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var legacy Entry
	for _, e := range scanAll(t, d) {
		if e.LegacyID == "legacy12" {
			legacy = e
		}
	}
	if err := d.Migrate(ctx, legacy, time.Now().Add(time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if len(synced) != 2 || strings.Contains(synced[1], "legacy12") || !strings.Contains(synced[1], d.n.Name("legacy12")) {
		t.Fatalf("syncs %v, want a second one after the migration's rename", synced)
	}

	fs.syncDir = func(string) error { return errors.New("injected fsync failure") }
	if err := d.Put(ctx, "durable2", strings.NewReader("abc"), 3, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("a failed directory sync was not reported")
	}
}
