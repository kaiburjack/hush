// Package blob stores encrypted file payloads on local disk or in
// S3-compatible object storage.
//
// Callers address files by secret ID; a file is stored under a keyed name
// derived from the ID (see Namer), so listing the directory or the bucket
// reveals no IDs. Files stored before keyed naming ("legacy" names: the ID
// itself) stay readable and are moved to their keyed name by Migrate.
package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/HBTGmbH/hush/internal/config"
)

var ErrNotFound = errors.New("blob not found")

// errNoNamer: the store was opened without a naming key (health checks).
var errNoNamer = errors.New("blob: no file naming key loaded")

type Store interface {
	// Put stores exactly size bytes from r under id, with the expiry of
	// the record that owns the file. It fails (and stores nothing) if r
	// yields fewer or more bytes.
	Put(ctx context.Context, id string, r io.Reader, size int64, expires time.Time) error
	// Get returns id's file, or ErrNotFound.
	Get(ctx context.Context, id string) (io.ReadCloser, int64, error)
	// Delete removes id's file (a no-op if it does not exist).
	Delete(ctx context.Context, id string) error
	// Scan calls fn for every stored file, and removes abandoned partial
	// uploads last modified before staleTemp.
	Scan(ctx context.Context, staleTemp time.Time, fn func(Entry) error) error
	// Expiry returns the expiry stored with a keyed file (zero when it is
	// missing or unparsable, or for a legacy file), or ErrNotFound.
	Expiry(ctx context.Context, e Entry) (time.Time, error)
	// Remove deletes a scanned file.
	Remove(ctx context.Context, e Entry) error
	// Migrate moves a legacy file to its keyed name with the given expiry
	// (a no-op if it is already gone). Afterwards it calls gone (when not
	// nil): if that reports the file's record certainly gone, the record
	// was deleted during the move (its Delete may have run before the keyed
	// copy existed), so the keyed copy is removed again rather than
	// outliving the record.
	Migrate(ctx context.Context, e Entry, expires time.Time, gone func(context.Context) bool) error
	// Check verifies the store is usable (health checks): the directory is
	// writable, or the bucket exists and is reachable.
	Check(ctx context.Context) error
}

// Entry is a stored file found by Scan.
type Entry struct {
	// LegacyID is the secret ID of a file still stored under its legacy
	// name (the ID itself); empty for a keyed name.
	LegacyID string
	Size     int64
	// Modified is when the file was last written, when known (zero for a
	// keyed file on disk, whose modification time holds its expiry).
	Modified time.Time
	// Expires is the stored expiry when the listing already carries it
	// (keyed files on disk); otherwise zero, and Store.Expiry reads it.
	Expires time.Time
	name    string
}

// FreeSpacer is implemented by stores on a local file system.
type FreeSpacer interface {
	FreeBytes() (uint64, error)
}

var validID = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

func checkID(id string) error {
	if !validID.MatchString(id) {
		return fmt.Errorf("invalid blob id %q", id)
	}
	return nil
}

// New opens the configured driver. n may be nil only when the store is
// used for Check alone (health checks).
func New(c config.Files, n *Namer) (Store, error) {
	switch c.Driver {
	case "disk":
		return NewDisk(c.Dir, n)
	case "s3":
		return NewS3(c.S3, n)
	}
	return nil, fmt.Errorf("unknown files driver %q", c.Driver)
}

// backend is a driver's name-level storage. Names passed in are either
// keyed names or valid IDs (legacy names).
type backend interface {
	put(ctx context.Context, name string, r io.Reader, size int64, expires time.Time) error
	// get returns ErrNotFound for a missing file.
	get(ctx context.Context, name string) (io.ReadCloser, int64, error)
	// remove is a no-op for a missing file.
	remove(ctx context.Context, name string) error
	// scan lists keyed and legacy names (and cleans stale temp files).
	scan(ctx context.Context, staleTemp time.Time, fn func(Entry) error) error
	expiry(ctx context.Context, name string) (time.Time, error)
	// adopt moves legacy to name with expires; a no-op if legacy is gone.
	adopt(ctx context.Context, legacy, name string, expires time.Time, size int64) error
	check(ctx context.Context) error
}

// keyed implements Store over a backend: IDs map to keyed names, with a
// fallback to legacy names for files stored before keyed naming.
type keyed struct {
	b backend
	n *Namer
}

func (k *keyed) name(id string) (string, error) {
	if err := checkID(id); err != nil {
		return "", err
	}
	if k.n == nil {
		return "", errNoNamer
	}
	return k.n.Name(id), nil
}

func (k *keyed) Put(ctx context.Context, id string, r io.Reader, size int64, expires time.Time) error {
	name, err := k.name(id)
	if err != nil {
		return err
	}
	if expires.IsZero() {
		return errors.New("blob: put without an expiry")
	}
	return scrub(k.b.put(ctx, name, r, size, expires), name)
}

func (k *keyed) Get(ctx context.Context, id string) (io.ReadCloser, int64, error) {
	name, err := k.name(id)
	if err != nil {
		return nil, 0, err
	}
	rc, size, err := k.b.get(ctx, name)
	if !errors.Is(err, ErrNotFound) {
		return rc, size, scrub(err, name)
	}
	// Not migrated yet: the legacy name.
	rc, size, err = k.b.get(ctx, id)
	if !errors.Is(err, ErrNotFound) {
		return rc, size, scrub(err, id)
	}
	// Migrated between the two reads.
	rc, size, err = k.b.get(ctx, name)
	return rc, size, scrub(err, name)
}

func (k *keyed) Delete(ctx context.Context, id string) error {
	name, err := k.name(id)
	if err != nil {
		return err
	}
	// The legacy name first: a concurrent Migrate either fails (its source
	// is gone) or has already produced the keyed file removed next.
	lerr := k.b.remove(ctx, id)
	return errors.Join(scrub(lerr, id), scrub(k.b.remove(ctx, name), name))
}

func (k *keyed) Scan(ctx context.Context, staleTemp time.Time, fn func(Entry) error) error {
	return k.b.scan(ctx, staleTemp, fn)
}

func (k *keyed) Expiry(ctx context.Context, e Entry) (time.Time, error) {
	if e.LegacyID != "" {
		return time.Time{}, nil
	}
	if !e.Expires.IsZero() {
		return e.Expires, nil
	}
	t, err := k.b.expiry(ctx, e.name)
	return t, scrub(err, e.name)
}

func (k *keyed) Remove(ctx context.Context, e Entry) error {
	if e.name == "" {
		return errors.New("blob: remove of an unscanned entry")
	}
	return scrub(k.b.remove(ctx, e.name), e.name)
}

func (k *keyed) Migrate(ctx context.Context, e Entry, expires time.Time, gone func(context.Context) bool) error {
	if e.LegacyID == "" || e.name != e.LegacyID {
		return errors.New("blob: migrate of a file that is not legacy-named")
	}
	name, err := k.name(e.LegacyID)
	if err != nil {
		return err
	}
	if expires.IsZero() {
		return errors.New("blob: migrate without an expiry")
	}
	if err := k.b.adopt(ctx, e.LegacyID, name, expires, e.Size); err != nil {
		return scrub(err, name, e.LegacyID)
	}
	// S3 copies, so a Delete that ran during the copy removed the legacy
	// object and a keyed one that did not exist yet.
	if gone == nil || !gone(ctx) {
		return nil
	}
	return scrub(errors.Join(k.b.remove(ctx, name), k.b.remove(ctx, e.LegacyID)), name, e.LegacyID)
}

func (k *keyed) Check(ctx context.Context) error { return k.b.check(ctx) }

// entry classifies a stored name: keyed, legacy, or not ours (ok false).
func entry(name string, size int64, modified time.Time) (Entry, bool) {
	switch {
	case isKeyedName(name):
		return Entry{name: name, Size: size, Modified: modified}, true
	case checkID(name) == nil:
		return Entry{name: name, LegacyID: name, Size: size, Modified: modified}, true
	}
	return Entry{}, false
}

// scrubbed is an error whose text has stored names removed; errors.Is and
// errors.As still see the original chain.
type scrubbed struct {
	msg string
	err error
}

func (e *scrubbed) Error() string { return e.msg }
func (e *scrubbed) Unwrap() error { return e.err }

// scrub removes stored names from err's text (paths and URLs in OS and
// HTTP errors), so logs never show one.
func scrub(err error, names ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, n := range names {
		if n != "" {
			msg = strings.ReplaceAll(msg, n, "<file>")
		}
	}
	if msg == err.Error() {
		return err
	}
	return &scrubbed{msg: msg, err: err}
}

// ---- Disk ----

// Disk stores files in a local directory. A keyed file's modification time
// is set to its expiry (the orphan sweep reads it back).
type Disk struct {
	keyed
	dir string
}

type diskFS struct {
	dir string
	// syncDir makes the renames in dir durable (syncDir; tests replace it).
	syncDir func(dir string) error
}

func NewDisk(dir string, n *Namer) (*Disk, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Disk{keyed: keyed{b: &diskFS{dir: dir, syncDir: syncDir}, n: n}, dir: dir}, nil
}

// exactCopy errors if the stream is shorter or longer than declared.
func exactCopy(dst io.Writer, r io.Reader, size int64) error {
	n, err := io.Copy(dst, io.LimitReader(r, size))
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("short upload: got %d of %d bytes", n, size)
	}
	var one [1]byte
	if m, _ := r.Read(one[:]); m > 0 {
		return errors.New("upload larger than declared size")
	}
	return nil
}

func (d *diskFS) path(name string) string { return filepath.Join(d.dir, name) }

func (d *diskFS) put(_ context.Context, name string, r io.Reader, size int64, expires time.Time) error {
	tmp, err := os.CreateTemp(d.dir, ".upload-*")
	if err != nil {
		return err
	}
	// No-op (ErrNotExist) after a successful rename; a leftover temp file
	// is removed by a later Scan.
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := exactCopy(tmp, r, size); err != nil {
		_ = tmp.Close() // best effort: the copy error is what we report
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() // best effort: the sync error is what we report
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// The expiry is set before the rename, so the file never appears
	// under its name without it (the orphan sweep would read the upload
	// time as an expiry that has passed).
	if err := os.Chtimes(tmp.Name(), time.Time{}, expires); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), d.path(name)); err != nil {
		return err
	}
	// The rename is a change to the directory: synced before the upload
	// is answered (and its secret becomes ready), so a power loss cannot
	// lose the file of a ready secret, as SQLite's synchronous=FULL keeps
	// its record. One more fsync per upload, after the file's own.
	return d.syncDir(d.dir)
}

func (d *diskFS) get(_ context.Context, name string) (io.ReadCloser, int64, error) {
	f, err := os.Open(d.path(name)) //nolint:gosec // G304: name is a keyed name or passed checkID (fixed charset, no separators), so the path stays in d.dir
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close() // read-only: Close cannot lose data
		return nil, 0, err
	}
	return f, st.Size(), nil
}

func (d *diskFS) remove(_ context.Context, name string) error {
	err := os.Remove(d.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (d *diskFS) scan(ctx context.Context, staleTemp time.Time, fn func(Entry) error) error {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		return err
	}
	for _, de := range entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		info, err := de.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if strings.HasPrefix(de.Name(), ".upload-") { // left behind by a crash
			if info.ModTime().Before(staleTemp) {
				_ = os.Remove(d.path(de.Name())) // best effort: retried on the next sweep
			}
			continue
		}
		e, ok := entry(de.Name(), info.Size(), info.ModTime())
		if !ok {
			continue
		}
		if e.LegacyID == "" {
			e.Expires, e.Modified = info.ModTime(), time.Time{}
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}

func (d *diskFS) expiry(_ context.Context, name string) (time.Time, error) {
	info, err := os.Stat(d.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, ErrNotFound
	}
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}

func (d *diskFS) adopt(_ context.Context, legacy, name string, expires time.Time, _ int64) error {
	// Expiry first, then the atomic rename: the keyed name never exists
	// without its expiry.
	err := os.Chtimes(d.path(legacy), time.Time{}, expires)
	if err == nil {
		err = os.Rename(d.path(legacy), d.path(name))
	}
	if errors.Is(err, os.ErrNotExist) { // deleted or migrated meanwhile
		return nil
	}
	if err != nil {
		return err
	}
	return d.syncDir(d.dir)
}

// check verifies that the directory exists and is writable.
func (d *diskFS) check(context.Context) error {
	f, err := os.CreateTemp(d.dir, ".health-*")
	if err != nil {
		return fmt.Errorf("files.dir not writable: %w", err)
	}
	name := f.Name()
	_, werr := f.Write([]byte("ok"))
	cerr := f.Close()
	rerr := os.Remove(name)
	if werr != nil || cerr != nil || rerr != nil {
		return fmt.Errorf("files.dir not writable: %w", errors.Join(werr, cerr, rerr))
	}
	return nil
}

// ---- S3 ----

// S3 stores files as objects under a key prefix. A keyed object carries
// its expiry as user metadata (X-Amz-Meta-Hush-Expires, RFC 3339 UTC).
type S3 struct {
	keyed
}

type s3Objects struct {
	c      *minio.Client
	bucket string
	prefix string
}

// s3ExpiresMeta is the user-metadata key (sent as X-Amz-Meta-Hush-Expires).
const s3ExpiresMeta = "Hush-Expires"

// s3PartSize is the multipart chunk minio-go buffers in memory per
// in-flight upload: the S3 minimum (5 MiB) instead of its 16+ MiB default.
// With 10,000 parts this still allows objects up to ~48 GiB.
const s3PartSize = 5 << 20

// s3IdleConnTimeout closes pooled connections to the object store before
// typical server-side idle timeouts (the client must time out first).
const s3IdleConnTimeout = 30 * time.Second

// s3MaxRetries is set explicitly (minio-go defaults to 10).
const s3MaxRetries = 3

func NewS3(c config.S3, n *Namer) (*S3, error) {
	tr, err := minio.DefaultTransport(c.UseSSL)
	if err != nil {
		return nil, err
	}
	tr.IdleConnTimeout = s3IdleConnTimeout
	cl, err := minio.New(c.Endpoint, &minio.Options{
		Creds:     credentials.NewStaticV4(c.AccessKey, c.SecretKey, ""),
		Secure:    c.UseSSL,
		Region:    c.Region,
		Transport: tr,
		// Retries must fit inside the request deadline. A streamed
		// (non-seekable) PUT is never retried; multipart parts and
		// GET/HEAD/DELETE requests are, before any byte reaches our caller.
		MaxRetries: s3MaxRetries,
	})
	if err != nil {
		return nil, err
	}
	return &S3{keyed: keyed{b: &s3Objects{c: cl, bucket: c.Bucket, prefix: c.Prefix}, n: n}}, nil
}

func expiresMeta(t time.Time) map[string]string {
	return map[string]string{s3ExpiresMeta: t.UTC().Format(time.RFC3339)}
}

func noSuchKey(err error) bool { return minio.ToErrorResponse(err).Code == "NoSuchKey" }

// put streams r to the object. r is read only during the call: minio-go
// reads multipart parts itself, but hands a single-part body to the HTTP
// transport, which may still be reading it when an early error answer has
// made PutObject return (and would read on). The caller owns r again once
// put returns (the upload handler then inspects the request body's state),
// so the reader is closed first: a read still running is waited for, and
// later ones fail.
func (s *s3Objects) put(ctx context.Context, name string, r io.Reader, size int64, expires time.Time) error {
	er := &exactReader{r: r, left: size}
	g := &gatedReader{r: er}
	_, err := s.c.PutObject(ctx, s.bucket, s.prefix+name, g, size,
		minio.PutObjectOptions{ContentType: "application/octet-stream", PartSize: s3PartSize, UserMetadata: expiresMeta(expires)})
	if err == nil {
		// Stored: also make sure nothing followed the declared size (a
		// consumer that stops reading at size never asked).
		err = g.finish()
		if err != nil {
			_ = s.remove(context.WithoutCancel(ctx), name) // best effort: the sweep removes a leftover
		}
	}
	g.close()
	return err
}

// exactReader yields exactly left bytes of r. A stream that ends early
// fails with an error; one that goes on beyond left fails before its last
// byte is handed out (0 bytes and the error), so no consumer can complete
// an object from it.
type exactReader struct {
	r      io.Reader
	left   int64
	size   int64 // bytes delivered so far
	probed bool  // the end of r was checked
	err    error
}

func (e *exactReader) Read(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	if e.left == 0 {
		if err := e.probe(); err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > e.left {
		p = p[:e.left]
	}
	n, err := e.r.Read(p)
	e.left -= int64(n)
	e.size += int64(n)
	if e.left == 0 {
		if perr := e.probe(); perr != nil {
			return 0, perr
		}
		return n, nil
	}
	if errors.Is(err, io.EOF) {
		e.err = fmt.Errorf("short upload: got %d of %d bytes", e.size, e.size+e.left)
		return n, e.err
	}
	if err != nil {
		e.err = err
	}
	return n, err
}

// probe checks that r has nothing beyond the declared size.
func (e *exactReader) probe() error {
	if e.probed {
		return e.err
	}
	e.probed = true
	var one [1]byte
	for {
		m, err := e.r.Read(one[:])
		if m > 0 {
			e.err = errors.New("upload larger than declared size")
			return e.err
		}
		if err != nil {
			return nil //nolint:nilerr // EOF, or a failure after every declared byte arrived: nothing is missing (as exactCopy)
		}
	}
}

// errReaderClosed: a read after put returned.
var errReaderClosed = errors.New("blob: read after the upload ended")

// gatedReader serialises reads with close: after close, which waits for a
// read in progress, every read fails.
type gatedReader struct {
	mu     sync.Mutex
	r      *exactReader
	closed bool
}

func (g *gatedReader) Read(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return 0, errReaderClosed
	}
	return g.r.Read(p)
}

// finish checks the end of the stream, unless the consumer already did.
func (g *gatedReader) finish() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.r.left > 0 {
		return fmt.Errorf("short upload: got %d of %d bytes", g.r.size, g.r.size+g.r.left)
	}
	return g.r.probe()
}

func (g *gatedReader) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
}

func (s *s3Objects) get(ctx context.Context, name string) (io.ReadCloser, int64, error) {
	obj, err := s.c.GetObject(ctx, s.bucket, s.prefix+name, minio.GetObjectOptions{})
	if err != nil {
		return nil, 0, err
	}
	st, err := obj.Stat()
	if err != nil {
		_ = obj.Close() // read-only: Close cannot lose data
		if noSuchKey(err) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	// Once bytes flow to our caller, a failure must end the stream (the
	// response is truncated), never restart or resume it: onceReader
	// refuses to read again after an error, and we never Seek.
	return &onceReader{rc: obj}, st.Size, nil
}

// onceReader turns the first read error into a permanent one, so nothing
// can splice a restarted stream onto bytes already delivered.
type onceReader struct {
	rc  io.ReadCloser
	err error
}

func (o *onceReader) Read(p []byte) (int, error) {
	if o.err != nil {
		return 0, o.err
	}
	n, err := o.rc.Read(p)
	if err != nil {
		o.err = err
	}
	return n, err
}

func (o *onceReader) Close() error { return o.rc.Close() }

func (s *s3Objects) remove(ctx context.Context, name string) error {
	return s.c.RemoveObject(ctx, s.bucket, s.prefix+name, minio.RemoveObjectOptions{})
}

// scan lists the objects under the prefix. Abandoned multipart uploads
// are left to the bucket's lifecycle rules.
func (s *s3Objects) scan(ctx context.Context, _ time.Time, fn func(Entry) error) error {
	for obj := range s.c.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{Prefix: s.prefix, Recursive: true}) {
		if obj.Err != nil {
			return obj.Err
		}
		e, ok := entry(strings.TrimPrefix(obj.Key, s.prefix), obj.Size, obj.LastModified)
		if !ok {
			continue
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}

// expiry reads the object's expiry metadata (one HEAD request).
func (s *s3Objects) expiry(ctx context.Context, name string) (time.Time, error) {
	info, err := s.c.StatObject(ctx, s.bucket, s.prefix+name, minio.StatObjectOptions{})
	if err != nil {
		if noSuchKey(err) {
			return time.Time{}, ErrNotFound
		}
		return time.Time{}, err
	}
	t, err := time.Parse(time.RFC3339, info.Metadata.Get("X-Amz-Meta-"+s3ExpiresMeta))
	if err != nil {
		return time.Time{}, nil //nolint:nilerr // missing or unparsable: the caller falls back to the object's age
	}
	return t, nil
}

// adopt copies legacy to name (server side, with the expiry metadata),
// then deletes legacy.
func (s *s3Objects) adopt(ctx context.Context, legacy, name string, expires time.Time, size int64) error {
	dst := minio.CopyDestOptions{Bucket: s.bucket, Object: s.prefix + name, UserMetadata: expiresMeta(expires), ReplaceMetadata: true}
	src := minio.CopySrcOptions{Bucket: s.bucket, Object: s.prefix + legacy}
	var err error
	if size < s3MaxCopySize {
		_, err = s.c.CopyObject(ctx, dst, src)
	} else {
		_, err = s.c.ComposeObject(ctx, dst, src) // multipart copy
	}
	if noSuchKey(err) { // deleted or migrated meanwhile
		return nil
	}
	if err != nil {
		return err
	}
	return s.remove(ctx, legacy)
}

// s3MaxCopySize is the largest object a single CopyObject may copy (5 GiB).
const s3MaxCopySize = 5 << 30

// check reports whether the bucket exists and is reachable.
func (s *s3Objects) check(ctx context.Context) error {
	ok, err := s.c.BucketExists(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("s3: %w", err)
	}
	if !ok {
		return fmt.Errorf("s3: bucket %q does not exist", s.bucket)
	}
	return nil
}
