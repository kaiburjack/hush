package server

// Regression tests for the error-handling audit (review6): fault injection
// in the record and blob stores, ported from the audit's probes S1-S7 and
// adapted to the fixed behaviour.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/HBTGmbH/hush/internal/audit"
	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/logging"
	"github.com/HBTGmbH/hush/internal/mail"
	"github.com/HBTGmbH/hush/internal/metrics"
	"github.com/HBTGmbH/hush/internal/store"
)

var errInjected = errors.New("dial tcp 10.0.0.5:6379: connect: connection refused")

// faultStore fails operations chosen by predicates.
type faultStore struct {
	store.Store
	mu        sync.Mutex
	failUpd   func(k store.Kind, n int) bool // n = 1-based count of Update calls for kind
	failDel   func(k store.Kind) bool
	failCrt   func(k store.Kind) error
	updCount  map[store.Kind]int
	honorCtx  bool
	updateErr error // returned by failing updates (default errInjected)
}

func (f *faultStore) Update(ctx context.Context, k store.Kind, id string, fn store.UpdateFunc) (store.Record, error) {
	if f.honorCtx && ctx.Err() != nil {
		return store.Record{}, ctx.Err()
	}
	f.mu.Lock()
	if f.updCount == nil {
		f.updCount = map[store.Kind]int{}
	}
	f.updCount[k]++
	n := f.updCount[k]
	fail := f.failUpd != nil && f.failUpd(k, n)
	uerr := f.updateErr
	f.mu.Unlock()
	if fail {
		if uerr != nil {
			return store.Record{}, uerr
		}
		return store.Record{}, errInjected
	}
	return f.Store.Update(ctx, k, id, fn)
}

func (f *faultStore) Get(ctx context.Context, k store.Kind, id string) (store.Record, error) {
	if f.honorCtx && ctx.Err() != nil {
		return store.Record{}, ctx.Err()
	}
	return f.Store.Get(ctx, k, id)
}

func (f *faultStore) Delete(ctx context.Context, k store.Kind, id string) (store.Record, error) {
	f.mu.Lock()
	fail := f.failDel != nil && f.failDel(k)
	f.mu.Unlock()
	if fail {
		return store.Record{}, errInjected
	}
	return f.Store.Delete(ctx, k, id)
}

func (f *faultStore) Create(ctx context.Context, r store.Record) error {
	f.mu.Lock()
	var err error
	if f.failCrt != nil {
		err = f.failCrt(r.Kind)
	}
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.Store.Create(ctx, r)
}

func (f *faultStore) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

// faultBlob fails Get / Put on demand.
type faultBlob struct {
	blob.Store
	failGet atomic.Bool
	putErr  atomic.Pointer[error]
}

func (b *faultBlob) Get(ctx context.Context, id string) (io.ReadCloser, int64, error) {
	if b.failGet.Load() {
		return nil, 0, errors.New("s3: RequestTimeout: 503 SlowDown")
	}
	return b.Store.Get(ctx, id)
}

func (b *faultBlob) Put(ctx context.Context, id string, r io.Reader, size int64, expires time.Time) error {
	if p := b.putErr.Load(); p != nil {
		_, _ = io.Copy(io.Discard, r)
		return *p
	}
	return b.Store.Put(ctx, id, r, size, expires)
}

type faultOpts struct {
	wrap    func(blob.Store) blob.Store
	mutate  func(*config.Config)
	metrics *metrics.Metrics
	// fastRetries makes detached cleanup retries immediate.
	fastRetries bool
	// transferGrace, when set, replaces Server.minTransferGrace.
	transferGrace time.Duration
}

func newFaultEnv(t *testing.T, st store.Store, o faultOpts) *env {
	t.Helper()
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Dir = t.TempDir()
	cfg.RateLimit.Enabled = false
	if o.mutate != nil {
		o.mutate(&cfg)
	}
	disk, err := blob.NewDisk(cfg.Files.Dir, testNamer(t))
	if err != nil {
		t.Fatal(err)
	}
	var bl blob.Store = disk
	if o.wrap != nil {
		bl = o.wrap(disk)
	}
	buf := &syncBuf{}
	bus := &events.Bus{}
	bus.Subscribe(audit.New(buf, true))
	if o.metrics != nil {
		bus.Subscribe(o.metrics)
	}
	ts := httptest.NewUnstartedServer(nil)
	static := fstest.MapFS{"index.html": {Data: []byte("<html><head><title>x</title></head><body></body></html>")}}
	srv, err := New(Options{Config: cfg, Store: st, Blobs: bl, Bus: bus, Static: static, Metrics: o.metrics,
		BaseURL: "http://" + ts.Listener.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	if o.fastRetries {
		srv.detachedRetries = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	}
	if o.transferGrace > 0 {
		srv.minTransferGrace = o.transferGrace
	}
	ts.Config.Handler = srv
	ts.Start()
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return &env{t: t, ts: ts, srv: srv, st: st, blobs: bl, audit: buf, client: &http.Client{Transport: testTransport, Jar: jar}}
}

func quotaCounter(t *testing.T, st store.Store) string {
	t.Helper()
	q, err := st.Get(context.Background(), store.KindQuota, totalBytesID)
	if err != nil {
		return "(none)"
	}
	n, err := decodeRec[quotaRec](q)
	if err != nil {
		return "(corrupt: " + string(q.Data) + ")"
	}
	return fmt.Sprintf(`{"n":%d}`, n.N) // the count only, not the re-derivations applied
}

// H1 (probe S1): the final uploading -> ready update fails after the blob
// was stored. It used to answer 409 and leave the secret "uploading" for
// good. Now: 503 with Retry-After, the secret is back to pending, and the
// retry succeeds.
func TestUploadFinalUpdateFailureIsRetryable(t *testing.T) {
	t.Parallel()

	fs := &faultStore{Store: store.NewMemory()}
	e := newFaultEnv(t, fs, faultOpts{fastRetries: true})
	payload := bytes.Repeat([]byte("x"), 64)
	c := createFile(t, e, false, len(payload))
	// Update #1 = pending->uploading, #2 = uploading->ready: fail #2 only.
	fs.set(func() { fs.failUpd = func(k store.Kind, n int) bool { return k == store.KindSecret && n == 2 } })
	r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken)
	if r.status != 503 || errCode(r) != "unavailable" || r.header.Get("Retry-After") == "" {
		t.Fatalf("first upload: %d %s (Retry-After %q)", r.status, r.body, r.header.Get("Retry-After"))
	}
	if st := fileState(t, e, c.ID); st != filePending {
		t.Fatalf("state after failure: %q, want pending", st)
	}
	fs.set(func() { fs.failUpd = nil })
	if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken); r.status != 204 {
		t.Fatalf("retry: %d %s", r.status, r.body)
	}
	if st := fileState(t, e, c.ID); st != fileReady {
		t.Fatalf("state after retry: %q", st)
	}
}

// H1: an unknown outcome on the final update that did apply is a success,
// and the blob is kept.
func TestUploadFinalUpdateOutcomeUnknownButApplied(t *testing.T) {
	t.Parallel()

	fs := &faultStore{Store: store.NewMemory()}
	e := newFaultEnv(t, fs, faultOpts{})
	payload := bytes.Repeat([]byte("u"), 64)
	c := createFile(t, e, false, len(payload))
	// Apply update #2, then report an unknown outcome.
	fs.Store = &applyThenFail{Store: fs.Store, n: 2}
	r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken)
	if r.status != 204 {
		t.Fatalf("upload: %d %s", r.status, r.body)
	}
	o, st := e.open(c.ID)
	if st != 200 {
		t.Fatalf("open %d", st)
	}
	if d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", *o.DownloadToken); d.status != 200 || !bytes.Equal(d.body, payload) {
		t.Fatalf("download %d", d.status)
	}
}

// applyThenFail applies the nth secret Update and then reports an unknown
// outcome.
type applyThenFail struct {
	store.Store
	n     int32
	count atomic.Int32
}

func (a *applyThenFail) Update(ctx context.Context, k store.Kind, id string, fn store.UpdateFunc) (store.Record, error) {
	rec, err := a.Store.Update(ctx, k, id, fn)
	if k == store.KindSecret && a.count.Add(1) == a.n && err == nil {
		return store.Record{}, store.ErrOutcomeUnknown
	}
	return rec, err
}

// H1: a client that aborts once the whole body is sent (its context is
// cancelled) no longer leaves the secret "uploading": the final update is
// detached from the request.
func TestUploadAbortAfterFullBodyCompletes(t *testing.T) {
	t.Parallel()

	fs := &faultStore{Store: store.NewMemory(), honorCtx: true}
	e := newFaultEnv(t, fs, faultOpts{})
	payload := bytes.Repeat([]byte("a"), 64)
	c := createFile(t, e, false, len(payload))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := &cancelAtEOF{r: bytes.NewReader(payload), cancel: cancel}
	req := httptest.NewRequestWithContext(ctx, "PUT", "/api/secrets/"+c.ID+"/file", body)
	req.ContentLength = int64(len(payload))
	req.Header.Set("X-Hush-Client", "1")
	req.Header.Set("X-Upload-Token", *c.UploadToken)
	e.srv.ServeHTTP(httptest.NewRecorder(), req)
	if st := fileState(t, e, c.ID); st != fileReady {
		t.Fatalf("state %q, want ready", st)
	}
}

type cancelAtEOF struct {
	r      io.Reader
	cancel context.CancelFunc
}

func (c *cancelAtEOF) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if errors.Is(err, io.EOF) {
		c.cancel()
	}
	return n, err
}

// M1 (probe S2): a blob backend outage on download answered 404 not_found.
// Now 503 unavailable with Retry-After, and the download works afterwards
// (for a one-time file too: the claim is restored).
func TestDownloadBlobOutageIs503(t *testing.T) {
	t.Parallel()

	for _, oneTime := range []bool{false, true} {
		var fb *faultBlob
		e := newFaultEnv(t, store.NewMemory(), faultOpts{wrap: func(b blob.Store) blob.Store { fb = &faultBlob{Store: b}; return fb }})
		payload := bytes.Repeat([]byte("y"), 64)
		c := createFile(t, e, oneTime, len(payload))
		if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken); r.status != 204 {
			t.Fatalf("upload %d", r.status)
		}
		o, st := e.open(c.ID)
		if st != 200 {
			t.Fatalf("open %d", st)
		}
		fb.failGet.Store(true)
		r := e.do("GET", "/api/secrets/"+c.ID+"/file", nil, "X-Download-Token", *o.DownloadToken)
		if r.status != 503 || errCode(r) != "unavailable" || r.header.Get("Retry-After") == "" {
			t.Fatalf("oneTime=%v outage: %d %s", oneTime, r.status, r.body)
		}
		fb.failGet.Store(false)
		if d := e.do("GET", "/api/secrets/"+c.ID+"/file", nil, "X-Download-Token", *o.DownloadToken); d.status != 200 || !bytes.Equal(d.body, payload) {
			t.Fatalf("oneTime=%v after the outage: %d", oneTime, d.status)
		}
	}
}

// M3 (probe S3): revoking during a store outage answered 500 internal
// without Retry-After. Now 503 unavailable with Retry-After.
func TestRevokeStoreOutageIs503(t *testing.T) {
	t.Parallel()

	fs := &faultStore{Store: store.NewMemory()}
	e := newFaultEnv(t, fs, faultOpts{})
	c := createText(e, true)
	fs.set(func() { fs.failDel = func(k store.Kind) bool { return k == store.KindSecret } })
	r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken)
	if r.status != 503 || errCode(r) != "unavailable" || r.header.Get("Retry-After") == "" {
		t.Fatalf("revoke with store down: %d %s Retry-After=%q", r.status, r.body, r.header.Get("Retry-After"))
	}
	fs.set(func() { fs.failDel = nil })
	if r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken); r.status != 204 {
		t.Fatalf("revoke after the outage: %d %s", r.status, r.body)
	}
}

// M2 (probe S4): a blob backend failure on upload answered 400. Now a full
// disk is 507 storage_full and any other backend failure 503; the secret
// is back to pending either way.
func TestUploadBlobFailureStatus(t *testing.T) {
	t.Parallel()

	cases := []struct {
		err    error
		status int
		code   string
	}{
		{&os.PathError{Op: "write", Path: "/var/lib/hush/files/.upload-1", Err: syscall.ENOSPC}, 507, "storage_full"},
		{errors.New("s3: 503 SlowDown"), 503, "unavailable"},
	}
	for _, tc := range cases {
		var fb *faultBlob
		e := newFaultEnv(t, store.NewMemory(), faultOpts{wrap: func(b blob.Store) blob.Store { fb = &faultBlob{Store: b}; return fb }})
		payload := bytes.Repeat([]byte("z"), 64)
		c := createFile(t, e, false, len(payload))
		perr := tc.err
		fb.putErr.Store(&perr)
		r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken)
		if r.status != tc.status || errCode(r) != tc.code {
			t.Fatalf("%v: %d %s", tc.err, r.status, r.body)
		}
		if st := fileState(t, e, c.ID); st != filePending {
			t.Fatalf("%v: state %q", tc.err, st)
		}
	}
}

// M4 (probe S5): a client that disconnects made the server log an ERROR
// "store unavailable" and record a 503. Now: Debug only, and status 499
// in metrics and the access log.
func TestClientAbortIs499NotAnOutage(t *testing.T) {
	// Not parallel: captures the global slog default.
	fs := &faultStore{Store: store.NewMemory(), honorCtx: true}
	m := metrics.New()
	e := newFaultEnv(t, fs, faultOpts{metrics: m})
	c := createText(e, true)
	logs := &syncBuf{}
	old := slog.Default()
	slog.SetDefault(logging.New(logs, logging.FormatText, slog.LevelDebug))
	defer slog.SetDefault(old)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the client is already gone
	req := httptest.NewRequestWithContext(ctx, "POST", "/api/secrets/"+c.ID+"/open", nil)
	req.Header.Set("X-Hush-Client", "1")
	e.srv.ServeHTTP(httptest.NewRecorder(), req)
	out := logs.String()
	if strings.Contains(out, "level=ERROR") {
		t.Fatalf("client abort logged as an error:\n%s", out)
	}
	if !strings.Contains(out, "status=499") {
		t.Fatalf("access log should record 499:\n%s", out)
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `code="499"`) || strings.Contains(rec.Body.String(), `code="503"`) {
		t.Fatalf("metrics should count 499, not 503:\n%s", grepLines(rec.Body.String(), "hush_http_requests_total"))
	}
	// The secret was not consumed.
	if _, st := e.open(c.ID); st != 200 {
		t.Fatalf("open after the aborted attempt: %d", st)
	}
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// L2 (probe S6): the final delete of a burned one-time file failed once
// (store blip) and the blob, record and quota stayed until expiry. The
// delete is now retried.
func TestOneTimeDownloadDeleteIsRetried(t *testing.T) {
	t.Parallel()

	fs := &faultStore{Store: store.NewMemory()}
	e := newFaultEnv(t, fs, faultOpts{fastRetries: true, mutate: func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 30 }})
	payload := bytes.Repeat([]byte("w"), 64)
	c := createFile(t, e, true, len(payload))
	if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken); r.status != 204 {
		t.Fatalf("upload %d", r.status)
	}
	o, st := e.open(c.ID)
	if st != 200 {
		t.Fatalf("open %d", st)
	}
	var base int
	fs.set(func() {
		base = fs.updCount[store.KindSecret]
		// next secret updates: #base+1 consumes the claim, #base+2 is the final delete (fails once)
		fs.failUpd = func(k store.Kind, n int) bool { return k == store.KindSecret && n == base+2 }
	})
	r := e.do("GET", "/api/secrets/"+c.ID+"/file", nil, "X-Download-Token", *o.DownloadToken)
	if r.status != 200 || !bytes.Equal(r.body, payload) {
		t.Fatalf("download %d", r.status)
	}
	if rc, _, err := e.blobs.Get(context.Background(), c.ID); err == nil {
		_ = rc.Close()
		t.Fatal("burned file still stored")
	}
	if _, err := fs.Store.Get(context.Background(), store.KindSecret, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("burned record still stored: %v", err)
	}
	if q := quotaCounter(t, fs.Store); q != `{"n":0}` {
		t.Fatalf("quota not released: %s", q)
	}
}

// L2: when the delete keeps failing, the sweeper treats the claimed and
// consumed record as burned (reason burned, receipt burned) and releases
// its quota exactly once.
func TestSweeperTreatsConsumedClaimAsBurned(t *testing.T) {
	t.Parallel()

	e := newFaultEnv(t, store.NewMemory(), faultOpts{mutate: func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 30 }})
	payload := bytes.Repeat([]byte("b"), 64)
	c := createFile(t, e, true, len(payload))
	if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken); r.status != 204 {
		t.Fatalf("upload %d", r.status)
	}
	if _, st := e.open(c.ID); st != 200 {
		t.Fatalf("open %d", st)
	}
	mutateSecret(t, e, c.ID, func(sr *secretRec) { sr.ClaimHash = nil }) // consumed, delete lost
	expireNow(t, e, store.KindSecret, c.ID)
	e.srv.SweepOnce(context.Background())
	if n := e.count(events.SecretDeleted, func(ev events.Event) bool { return ev.Details["reason"] == events.ReasonBurned }); n != 1 {
		t.Fatalf("burned events %d", n)
	}
	var rc receiptResp
	if r := e.do("GET", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken); r.status == 200 {
		r.json(&rc)
		if rc.Status != statusBurned {
			t.Fatalf("receipt %s", r.body)
		}
	}
	if q := quotaCounter(t, e.st); q != `{"n":0}` {
		t.Fatalf("quota: %s", q)
	}
}

func expireNow(t *testing.T, e *env, kind store.Kind, id string) {
	t.Helper()
	if _, err := e.st.Update(context.Background(), kind, id, func(rec store.Record) (*store.Record, error) {
		rec.ExpiresAt = time.Now().Add(-time.Second)
		return &rec, nil
	}); err != nil {
		t.Fatal(err)
	}
}

// L1 (probe S7): a panic after the response started appended a JSON error
// to the 200 body. Now the connection is aborted (truncated response), the
// stack is logged, and status 500 is recorded.
func TestPanicAfterHeadersAbortsConnection(t *testing.T) {
	// Not parallel: captures the global slog default.
	m := metrics.New()
	e := newFaultEnv(t, store.NewMemory(), faultOpts{metrics: m})
	logs := &syncBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	defer slog.SetDefault(old)
	h := e.srv.requestID(e.srv.recoverer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("FILEBYTES"))
		_ = http.NewResponseController(w).Flush() // streaming: the status line is out
		panic("boom mid-stream")
	})))
	ts := httptest.NewServer(h)
	defer ts.Close()
	greq, err := http.NewRequestWithContext(t.Context(), "GET", ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ts.Client().Do(greq)
	if err != nil {
		t.Fatal(err)
	}
	b, rerr := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if strings.Contains(string(b), `"code":"internal"`) {
		t.Fatalf("JSON error appended to a started body: %q", b)
	}
	if rerr == nil {
		t.Fatalf("the truncated response must fail to read (got %q)", b)
	}
	if !strings.Contains(logs.String(), "boom mid-stream") || !strings.Contains(logs.String(), "stack=") {
		t.Fatalf("panic log without stack: %s", logs.String())
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `code="500"`) {
		t.Fatalf("panic not counted as 500:\n%s", grepLines(rec.Body.String(), "hush_http_requests_total"))
	}
}

// L4 (review5): a panic before the response started answers 500 JSON and
// is counted in metrics.
func TestPanicBeforeHeadersIs500(t *testing.T) {
	t.Parallel()

	m := metrics.New()
	e := newFaultEnv(t, store.NewMemory(), faultOpts{metrics: m})
	h := e.srv.requestID(e.srv.recoverer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("early") })))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/api/config", nil))
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), `"internal"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	mr := httptest.NewRecorder()
	m.Handler().ServeHTTP(mr, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if !strings.Contains(mr.Body.String(), `code="500"`) {
		t.Fatal("panic not counted")
	}
}

// L3: reserved file bytes are released when the create fails, but not on
// an unknown outcome (the record may exist; the re-derivation reconciles).
func TestCreateFailureQuotaRelease(t *testing.T) {
	t.Parallel()

	fs := &faultStore{Store: store.NewMemory()}
	e := newFaultEnv(t, fs, faultOpts{mutate: func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 30 }})
	body := map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "hasFile": true, "fileSize": 1000}
	fs.set(func() {
		fs.failCrt = func(k store.Kind) error {
			if k == store.KindSecret {
				return errInjected
			}
			return nil
		}
	})
	if r := e.do("POST", "/api/secrets", body); r.status != 503 {
		t.Fatalf("create with store down: %d %s", r.status, r.body)
	}
	if q := quotaCounter(t, fs.Store); q != `{"n":0}` {
		t.Fatalf("released: %s", q)
	}
	fs.set(func() {
		fs.failCrt = func(k store.Kind) error {
			if k == store.KindSecret {
				return store.ErrOutcomeUnknown
			}
			return nil
		}
	})
	if r := e.do("POST", "/api/secrets", body); r.status != 503 || errCode(r) != "outcome_unknown" {
		t.Fatalf("create, unknown outcome: %d %s", r.status, r.body)
	}
	if q := quotaCounter(t, fs.Store); q != `{"n":1064}` { // the file and its 64-byte envelope
		t.Fatalf("kept for an unknown outcome: %s", q)
	}
}

// L4: the re-derivation of max_total_bytes counts files not uploaded yet
// (their reservation used to vanish, and was subtracted again later).
func TestRederiveCountsPendingUploads(t *testing.T) {
	t.Parallel()

	e := newFaultEnv(t, store.NewMemory(), faultOpts{mutate: func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 30 }})
	pending := createFile(t, e, false, 1000)
	done := createFile(t, e, false, 64)
	if r := e.do("PUT", "/api/secrets/"+done.ID+"/file", bytes.Repeat([]byte("d"), 64), "X-Upload-Token", *done.UploadToken); r.status != 204 {
		t.Fatalf("upload %d", r.status)
	}
	e.srv.RederiveTotalBytes(context.Background())
	if q := quotaCounter(t, e.st); q != `{"n":1192}` {
		t.Fatalf("re-derived %s, want 1192 (1000 pending + 64 stored + two 64-byte envelopes)", q)
	}
	if r := e.do("PUT", "/api/secrets/"+pending.ID+"/file", bytes.Repeat([]byte("p"), 1000), "X-Upload-Token", *pending.UploadToken); r.status != 204 {
		t.Fatalf("upload %d", r.status)
	}
	e.srv.RederiveTotalBytes(context.Background())
	if q := quotaCounter(t, e.st); q != `{"n":1192}` {
		t.Fatalf("after the upload: %s", q)
	}
}

// L5: a failed receipt write returned 201 with a null receipt token (and
// dropped the notification). Now the secret is removed and 503 returned.
func TestReceiptCreateFailureIs503(t *testing.T) {
	t.Parallel()

	fs := &faultStore{Store: store.NewMemory()}
	e := newFaultEnv(t, fs, faultOpts{mutate: func(c *config.Config) { c.Limits.MaxTotalBytes = 1 << 30 }})
	fs.set(func() {
		fs.failCrt = func(k store.Kind) error {
			if k == store.KindReceipt {
				return errInjected
			}
			return nil
		}
	})
	r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "receipt": true,
		"hasFile": true, "fileSize": 500})
	if r.status != 503 || errCode(r) != "unavailable" {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	if n := e.count(events.SecretCreated, nil); n != 0 {
		t.Fatalf("secret.created emitted for a removed secret")
	}
	if q := quotaCounter(t, fs.Store); q != `{"n":0}` {
		t.Fatalf("quota: %s", q)
	}
}

// L7: a corrupt record answered 503 forever. Now 500 internal once (logged),
// the record is expired, and the next request answers 404.
func TestCorruptRecordIs500Once(t *testing.T) {
	t.Parallel()

	e := newFaultEnv(t, store.NewMemory(), faultOpts{})
	id := "CORRUPTcorrupt01234567"
	if err := e.st.Create(context.Background(), store.Record{Kind: store.KindSecret, ID: id, Data: []byte(`{"c":42}`),
		ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r := e.do("GET", "/api/secrets/"+id, nil)
	if r.status != 500 || errCode(r) != "internal" {
		t.Fatalf("first: %d %s", r.status, r.body)
	}
	if r := e.do("GET", "/api/secrets/"+id, nil); r.status != 404 {
		t.Fatalf("second: %d %s", r.status, r.body)
	}
}

// L6: a code mail refused synchronously (queue full) used up the secret's
// and the address's budgets although nothing was sent; they are refunded.
func TestCodeMailNotQueuedRefundsBudget(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	c := mustCreate(t, alice, map[string]any{"recipient": "bob@partner.test"})
	e.srv.mailer = rejectingSender{}
	bob := e.fresh(t)
	for range 2 {
		if r := bob.do("POST", "/api/secrets/"+c.ID+"/code", map[string]any{"email": "bob@partner.test"}); r.status != 202 {
			t.Fatalf("code request: %d", r.status)
		}
		e.srv.bg.Wait()
	}
	sr := loadSecret(t, e, c.ID)
	if sr.CodeTotal != 0 || len(sr.CodeSends) != 0 || sr.CodeMAC != nil {
		t.Fatalf("budget not refunded: total %d sends %d", sr.CodeTotal, len(sr.CodeSends))
	}
	if n := e.count(events.SecretCodeRequested, func(ev events.Event) bool { return ev.Details["reason"] == "mail_not_queued" }); n != 2 {
		t.Fatalf("events with reason mail_not_queued: %d", n)
	}
	capRec, err := e.st.Get(context.Background(), store.KindMailCap, e.srv.capKey("addr", "bob@partner.test"))
	if err == nil && string(capRec.Data) != `{"n":0}` {
		t.Fatalf("address cap not released: %s", capRec.Data)
	}
}

type rejectingSender struct{}

func (rejectingSender) Send(mail.Message) bool { return false }

// L10: WaitIdle reports running handlers, so shutdown can wait for them
// before closing the store.
func TestWaitIdleTracksRunningHandlers(t *testing.T) {
	t.Parallel()

	e := newFaultEnv(t, store.NewMemory(), faultOpts{})
	release := make(chan struct{})
	started := make(chan struct{})
	h := e.srv.requestID(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(started)
		<-release
	}))
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), "GET", "/", nil))
		close(done)
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if e.srv.WaitIdle(ctx) {
		t.Fatal("idle while a handler runs")
	}
	close(release)
	<-done
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if !e.srv.WaitIdle(ctx2) {
		t.Fatal("not idle after the handler returned")
	}
}

// L11: an upload below limits.min_transfer_bytes_per_sec got a generic
// 400; it now gets 408 too_slow, and the secret is back to pending.
func TestSlowUploadIs408TooSlow(t *testing.T) {
	t.Parallel()

	e := newFaultEnv(t, store.NewMemory(), faultOpts{transferGrace: 10 * time.Millisecond, mutate: func(c *config.Config) { c.Limits.MinTransferBytesPerSec = 1 << 30 }})
	payload := bytes.Repeat([]byte("s"), 64)
	c := createFile(t, e, false, len(payload))
	req := httptest.NewRequestWithContext(t.Context(), "PUT", "/api/secrets/"+c.ID+"/file", &slowReader{r: bytes.NewReader(payload), pause: 15 * time.Millisecond})
	req.ContentLength = int64(len(payload))
	req.Header.Set("X-Hush-Client", "1")
	req.Header.Set("X-Upload-Token", *c.UploadToken)
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	if rec.Code != 408 || !strings.Contains(rec.Body.String(), `"too_slow"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if st := fileState(t, e, c.ID); st != filePending {
		t.Fatalf("state %q", st)
	}
}

type slowReader struct {
	r     io.Reader
	pause time.Duration
}

func (s *slowReader) Read(p []byte) (int, error) {
	time.Sleep(s.pause)
	if len(p) > 8 {
		p = p[:8]
	}
	return s.r.Read(p)
}
