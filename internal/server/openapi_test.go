package server

// The OpenAPI contract test: docs/openapi.yaml is the machine-readable
// HTTP contract, and these tests keep it true.
//
//   - TestOpenAPISpec: the file is a valid OpenAPI 3.1 document.
//   - TestOpenAPIRoutes: the spec's operations and the server's mux
//     patterns match in both directions.
//   - TestOpenAPIContract: real traffic against in-process servers (every
//     feature on) is validated against the spec, request and response, and
//     every operation and documented status must be exercised (or be listed
//     in contractAllowlist with a reason).
//
// kin-openapi is a test-only dependency: the hush binary never imports it.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"

	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/mail/mailtest"
	"github.com/HBTGmbH/hush/internal/metrics"
	"github.com/HBTGmbH/hush/internal/store"
)

const openapiPath = "../../docs/openapi.yaml"

// loadOpenAPI loads and validates the spec once per test binary (the
// document is only read afterwards, so it is shared by parallel tests).
var loadOpenAPI = sync.OnceValues(func() (*openapi3.T, error) {
	doc, err := openapi3.NewLoader().LoadFromFile(openapiPath)
	if err != nil {
		return nil, err
	}
	if err := doc.Validate(context.Background()); err != nil {
		return nil, fmt.Errorf("invalid OpenAPI document: %w", err)
	}
	return doc, nil
})

func openapiDoc(t *testing.T) *openapi3.T {
	t.Helper()
	doc, err := loadOpenAPI()
	if err != nil {
		t.Fatalf("docs/openapi.yaml: %v", err)
	}
	return doc
}

// specOp is one operation of the spec.
type specOp struct {
	id, method, path string
	item             *openapi3.PathItem
	op               *openapi3.Operation
	segs             []string
}

func specOps(doc *openapi3.T) []*specOp {
	var ops []*specOp
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			ops = append(ops, &specOp{id: op.OperationID, method: method, path: path, item: item, op: op,
				segs: strings.Split(strings.Trim(path, "/"), "/")})
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].id < ops[j].id })
	return ops
}

// statuses returns the documented statuses of op.
func (o *specOp) statuses() []int {
	var out []int
	for k := range o.op.Responses.Map() {
		if n, err := strconv.Atoi(k); err == nil {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func isParam(seg string) bool { return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") }

// match finds the operation for a request: the path template with the
// most literal segments wins (as in ServeMux); {path} of /branding/{path}
// takes the rest of the path. HEAD matches a GET operation unless the path
// has a HEAD operation of its own.
func matchOp(ops []*specOp, method, path string) (*specOp, map[string]string) {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	var best *specOp
	var bestParams map[string]string
	bestLit := -1
	for _, o := range ops {
		if o.method != method && (method != http.MethodHead || o.method != http.MethodGet || o.item.Head != nil) {
			continue
		}
		params, lit, ok := matchSegs(o.segs, segs)
		if ok && lit > bestLit {
			best, bestParams, bestLit = o, params, lit
		}
	}
	return best, bestParams
}

func matchSegs(tmpl, segs []string) (map[string]string, int, bool) {
	params := map[string]string{}
	lit := 0
	for i, ts := range tmpl {
		if i >= len(segs) {
			return nil, 0, false
		}
		switch {
		case ts == "{path}" && i == len(tmpl)-1:
			params["path"] = strings.Join(segs[i:], "/")
			return params, lit, segs[i] != ""
		case isParam(ts):
			if segs[i] == "" {
				return nil, 0, false
			}
			params[strings.Trim(ts, "{}")] = segs[i]
		case ts != segs[i]:
			return nil, 0, false
		default:
			lit++
		}
	}
	return params, lit, len(tmpl) == len(segs)
}

// ---------------------------------------------------------------- spec

func TestOpenAPISpec(t *testing.T) {
	t.Parallel()

	doc := openapiDoc(t) // loads and validates (kin-openapi, JSON Schema 2020-12)
	if !doc.IsOpenAPI31OrLater() || !strings.HasPrefix(doc.OpenAPI, "3.1.") {
		t.Fatalf("openapi: %q, want 3.1.x", doc.OpenAPI)
	}
	if doc.Info.License == nil || doc.Info.License.Identifier != "MIT" {
		t.Error("info.license must be MIT")
	}
	seen := map[string]bool{}
	for _, o := range specOps(doc) {
		name := o.method + " " + o.path
		switch {
		case o.id == "":
			t.Errorf("%s: no operationId", name)
		case seen[o.id]:
			t.Errorf("%s: duplicate operationId %s", name, o.id)
		}
		seen[o.id] = true
		if len(o.op.Tags) == 0 {
			t.Errorf("%s: no tags", o.id)
		}
		if len(o.statuses()) == 0 {
			t.Errorf("%s: no responses", o.id)
		}
		// Every non-GET /api call needs the CSRF header.
		if strings.HasPrefix(o.path, "/api/") && o.method != http.MethodGet && o.method != http.MethodHead {
			if p := o.op.Parameters.GetByInAndName("header", "X-Hush-Client"); p == nil || !p.Required {
				t.Errorf("%s: X-Hush-Client is not a required header", o.id)
			}
		}
	}
}

// --------------------------------------------------------------- routes

// routeAllowlist: mux patterns that are deliberately not operations.
var routeAllowlist = map[string]string{
	"/api/":       "catch-all: unknown /api/ paths answer 404 not_found (stated in info.description)",
	"/mock-oidc/": "the development-only mock identity provider (auth.mock), not part of the API",
}

// TestOpenAPIRoutes compares the server's routes with the spec in both
// directions. A ServeMux cannot list its patterns, so routes() records
// them (Server.patterns); each spec operation is resolved through the mux
// itself, which also checks that the spec's path templates reach the
// handler they document.
func TestOpenAPIRoutes(t *testing.T) {
	t.Parallel()

	doc := openapiDoc(t)
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Dir = t.TempDir()
	cfg.Addr, cfg.PublicURL = "127.0.0.1:1337", "http://127.0.0.1:1337"
	cfg.Auth.Enabled, cfg.Auth.Mock = true, true
	cfg.Metrics.Enabled = true
	cfg.Theme.AssetsDir = t.TempDir()
	writeTestFile(t, filepath.Join(cfg.Theme.AssetsDir, "logo.svg"), "<svg/>")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{Config: cfg, Store: store.NewMemory(), Metrics: metrics.New(), BaseURL: cfg.PublicURL,
		Static: fstest.MapFS{"index.html": {Data: []byte("<html></html>")}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	if len(srv.patterns) == 0 {
		t.Fatal("routes() recorded no patterns")
	}

	hit := map[string]bool{}
	for _, o := range specOps(doc) {
		target := exampleTarget(o)
		req := httptest.NewRequestWithContext(t.Context(), o.method, target, nil)
		_, pattern := srv.mux.Handler(req)
		switch {
		case pattern == "":
			t.Errorf("%s (%s %s): no route on the server (%s %s is 404 or 405)", o.id, o.method, o.path, o.method, target)
			continue
		case routeAllowlist[pattern] != "":
			t.Errorf("%s (%s %s): only reaches the catch-all %q, no route of its own", o.id, o.method, o.path, pattern)
			continue
		}
		hit[pattern] = true
		method, ppath, ok := strings.Cut(pattern, " ")
		if !ok {
			method, ppath = "", pattern
		}
		if method != "" && method != o.method && (o.method != http.MethodHead || method != http.MethodGet) {
			t.Errorf("%s: %s %s reached %q", o.id, o.method, o.path, pattern)
		}
		if !strings.HasSuffix(ppath, "/") && ppath != o.path {
			t.Errorf("%s: spec path %s, server pattern %q", o.id, o.path, pattern)
		}
	}
	for _, p := range srv.patterns {
		if routeAllowlist[p] == "" && !hit[p] {
			t.Errorf("route %q has no operation in docs/openapi.yaml", p)
		}
	}
	for p := range routeAllowlist {
		if !slices.Contains(srv.patterns, p) {
			t.Errorf("routeAllowlist: %q is no longer registered", p)
		}
	}
}

// exampleTarget fills a path template with values the server routes.
func exampleTarget(o *specOp) string {
	segs := make([]string, len(o.segs))
	for i, s := range o.segs {
		switch {
		case !isParam(s):
			segs[i] = s
		case s == "{page}":
			segs[i] = "dashboard"
		case s == "{path}":
			segs[i] = "logo.svg"
		case s == "{file}":
			segs[i] = "app-1.js"
		default:
			segs[i] = "abcdefgh12345678"
		}
	}
	return "/" + strings.Join(segs, "/")
}

// --------------------------------------------------------------- traffic

// contractRun validates traffic and counts which operation answered which
// status.
type contractRun struct {
	doc *openapi3.T
	ops []*specOp
	mu  sync.Mutex
	hit map[string]map[int]int
}

func (c *contractRun) record(op string, status int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hit[op] == nil {
		c.hit[op] = map[int]int{}
	}
	c.hit[op][status]++
}

// checker is the http.Handler of a test server: it serves through the
// real server and validates each exchange against the spec. Mismatches
// are collected and reported when the test ends (handlers may outlive the
// client's view of a response).
type checker struct {
	run  *contractRun
	next http.Handler
	mu   sync.Mutex
	errs []string
}

func (c *checker) failf(format string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.errs = append(c.errs, fmt.Sprintf(format, args...))
}

func (c *checker) report(t *testing.T) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.errs {
		t.Error("docs/openapi.yaml contract: " + e)
	}
}

// teeBody keeps (up to max bytes of) what the handler reads.
type teeBody struct {
	io.ReadCloser
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *teeBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.mu.Lock()
	if room := b.max - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(n, room)])
	}
	b.mu.Unlock()
	return n, err
}

func (b *teeBody) bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

// recorder captures the status, headers (as sent) and body of a response.
type recorder struct {
	http.ResponseWriter
	mu     sync.Mutex
	status int
	header http.Header
	body   bytes.Buffer
}

func (r *recorder) WriteHeader(code int) {
	r.mu.Lock()
	if r.status == 0 && code >= 200 {
		r.status, r.header = code, r.ResponseWriter.Header().Clone()
	}
	r.mu.Unlock()
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	if r.status == 0 {
		r.status, r.header = http.StatusOK, r.ResponseWriter.Header().Clone()
	}
	if room := 1<<20 - r.body.Len(); room > 0 {
		r.body.Write(p[:min(len(p), room)])
	}
	r.mu.Unlock()
	return r.ResponseWriter.Write(p)
}

func (r *recorder) ReadFrom(src io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{r}, src) // through Write, so the body is recorded
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (c *checker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/mock-oidc/") { // dev-only, not in the spec
		c.next.ServeHTTP(w, r)
		return
	}
	reqHeader := r.Header.Clone()
	if r.ContentLength >= 0 && reqHeader.Get("Content-Length") == "" && r.Body != nil && r.Body != http.NoBody {
		reqHeader.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	var tee *teeBody
	if r.Body != nil && r.Body != http.NoBody {
		tee = &teeBody{ReadCloser: r.Body, max: 1 << 20}
		r.Body = tee
	}
	rec := &recorder{ResponseWriter: w}
	c.next.ServeHTTP(rec, r)
	var body []byte
	if tee != nil {
		body = tee.bytes()
	}
	rec.mu.Lock()
	status, header, respBody := rec.status, rec.header, bytes.Clone(rec.body.Bytes())
	rec.mu.Unlock()
	if status == 0 {
		status, header = http.StatusOK, w.Header().Clone()
	}
	c.check(context.WithoutCancel(r.Context()), r, reqHeader, body, status, header, respBody)
}

// authenticate checks that a request presents the credential a security
// scheme names (validity is the server's business).
func authenticate(_ context.Context, in *openapi3filter.AuthenticationInput) error {
	r, s := in.RequestValidationInput.Request, in.SecurityScheme
	ok := false
	switch {
	case s.Type == "http" && s.Scheme == "bearer":
		ok = strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")
	case s.Type == "apiKey" && s.In == "header":
		ok = r.Header.Get(s.Name) != ""
	case s.Type == "apiKey" && s.In == "cookie":
		// __Host- is dropped on plain HTTP; hush_grant_{id} is a prefix.
		want := strings.TrimPrefix(s.Name, "__Host-")
		prefix, templated := strings.CutSuffix(want, "{id}")
		for _, ck := range r.Cookies() {
			name := strings.TrimPrefix(ck.Name, "__Host-")
			if name == want || (templated && strings.HasPrefix(name, prefix)) {
				ok = true
			}
		}
	}
	if !ok {
		return fmt.Errorf("no %s credential", in.SecuritySchemeName)
	}
	return nil
}

func (c *checker) check(ctx context.Context, r *http.Request, reqHeader http.Header, reqBody []byte, status int, header http.Header, body []byte) {
	name := r.Method + " " + r.URL.Path
	o, params := matchOp(c.run.ops, r.Method, r.URL.Path)
	if o == nil {
		c.failf("%s answered %d but matches no operation", name, status)
		return
	}
	c.run.record(o.id, status)
	name = fmt.Sprintf("%s (%s)", o.id, name)

	vreq := r.Clone(ctx)
	vreq.Header = reqHeader
	vreq.Body = io.NopCloser(bytes.NewReader(reqBody))
	route := &routers.Route{Spec: c.run.doc, Path: o.path, PathItem: o.item, Method: o.method, Operation: o.op}
	opts := &openapi3filter.Options{AuthenticationFunc: authenticate, IncludeResponseStatus: true, MultiError: true}
	if mt, _, _ := mime.ParseMediaType(reqHeader.Get("Content-Type")); mt != "application/json" && len(reqBody) > 0 {
		opts.ExcludeRequestBody = true // a stream (uploads): no schema to check
	}
	in := &openapi3filter.RequestValidationInput{Request: vreq, PathParams: params, Route: route, Options: opts}
	if err := openapi3filter.ValidateRequest(ctx, in); err != nil && status < 400 {
		c.failf("%s: the request does not match the spec, but the server accepted it (%d): %v", name, status, err)
	}

	resp := o.op.Responses.Status(status)
	if resp == nil {
		c.failf("%s: status %d is not documented (body %.200q)", name, status, body)
		return
	}
	if header.Get("Content-Type") == "" && len(body) > 0 {
		header.Set("Content-Type", http.DetectContentType(body)) // what net/http sends
	}
	if r.Method == http.MethodHead || status == http.StatusNotModified {
		// kin-openapi skips these; check the headers (there is no body).
		for hn, h := range resp.Value.Headers {
			if h.Value.Required && header.Get(hn) == "" {
				c.failf("%s: %d without the required header %s", name, status, hn)
			}
		}
		if r.Method == http.MethodHead && status != http.StatusNotModified {
			// Validate the header values as for GET (kin-openapi skips HEAD).
			get := *in
			get.Request = vreq.Clone(ctx)
			get.Request.Method = http.MethodGet
			hopts := *opts
			hopts.ExcludeResponseBody = true
			out := &openapi3filter.ResponseValidationInput{RequestValidationInput: &get, Status: status, Header: header, Options: &hopts}
			out.SetBodyBytes(nil)
			if err := openapi3filter.ValidateResponse(ctx, out); err != nil {
				c.failf("%s: response %d: %v", name, status, err)
			}
		}
		return
	}
	out := &openapi3filter.ResponseValidationInput{RequestValidationInput: in, Status: status, Header: header, Options: opts}
	out.SetBodyBytes(body)
	if err := openapi3filter.ValidateResponse(ctx, out); err != nil {
		c.failf("%s: response %d does not match the spec: %v (body %.300q)", name, status, err, body)
	}
}

// ------------------------------------------------------- environments

// outageStore fails the record store on demand: down = every operation
// fails (a storage outage), full = every write (deletes too: SQLite needs
// journal space for them) fails with ErrStorageFull. Session
// revocation lookups keep working, so signed-in calls reach the handlers.
type outageStore struct {
	store.Store
	mode atomic.Int32
}

const (
	storeUp int32 = iota
	storeDown
	storeFull
)

func (s *outageStore) fail(k store.Kind, write bool) error {
	if k == store.KindRevokedSession {
		return nil
	}
	switch s.mode.Load() {
	case storeDown:
		return errInjected
	case storeFull:
		if write {
			return store.ErrStorageFull
		}
	}
	return nil
}

func (s *outageStore) Create(ctx context.Context, r store.Record) error {
	if err := s.fail(r.Kind, true); err != nil {
		return err
	}
	return s.Store.Create(ctx, r)
}

func (s *outageStore) Get(ctx context.Context, k store.Kind, id string) (store.Record, error) {
	if err := s.fail(k, false); err != nil {
		return store.Record{}, err
	}
	return s.Store.Get(ctx, k, id)
}

func (s *outageStore) Update(ctx context.Context, k store.Kind, id string, fn store.UpdateFunc) (store.Record, error) {
	if err := s.fail(k, true); err != nil {
		return store.Record{}, err
	}
	return s.Store.Update(ctx, k, id, fn)
}

func (s *outageStore) Delete(ctx context.Context, k store.Kind, id string) (store.Record, error) {
	if err := s.fail(k, true); err != nil {
		return store.Record{}, err
	}
	return s.Store.Delete(ctx, k, id)
}

func (s *outageStore) ListByOwner(ctx context.Context, k store.Kind, owner string) ([]store.Record, error) {
	if err := s.fail(k, false); err != nil {
		return nil, err
	}
	return s.Store.ListByOwner(ctx, k, owner)
}

func (s *outageStore) Ping(ctx context.Context) error {
	if s.mode.Load() == storeDown {
		return errInjected
	}
	return s.Store.Ping(ctx)
}

// cenv is a contract test server: memory store, mock sign-in, an API
// token, files, receipts, requests, restricted recipients with email codes
// (SMTP into a fake server), metrics on the main listener, branding files.
type cenv struct {
	*env
	h     *checker
	out   *outageStore
	sink  *mailtest.Server
	mails int
}

type cenvOpts struct {
	mutate   func(*config.Config)
	noStatic bool
	grace    time.Duration // Server.minTransferGrace
}

func noFollow(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (c *contractRun) newEnv(t *testing.T, o cenvOpts) *cenv {
	t.Helper()
	sink, err := mailtest.Start("127.0.0.1:0", mailtest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	base := "http://" + ts.Listener.Addr().String()
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Dir = t.TempDir()
	cfg.RateLimit.Enabled = false
	cfg.Addr, cfg.PublicURL = "127.0.0.1:0", base
	cfg.Auth.Enabled, cfg.Auth.Mock = true, true // require_for_create stays on (API tokens need it)
	cfg.Auth.AllowedDomains = []string{"example.com"}
	cfg.Auth.SessionKey = parityKey
	cfg.Auth.APITokens = []string{"ci:" + parityToken}
	cfg.RestrictedRecipients.Enabled, cfg.RestrictedRecipients.EmailCodes = true, true
	cfg.SMTP = config.SMTP{Host: "127.0.0.1", Port: sink.Port(), TLS: "none", From: "hush@example.com"}
	cfg.Metrics.Enabled = true
	cfg.Theme.AssetsDir = t.TempDir()
	writeTestFile(t, filepath.Join(cfg.Theme.AssetsDir, "logo.svg"), `<svg xmlns="http://www.w3.org/2000/svg"></svg>`)
	if o.mutate != nil {
		o.mutate(&cfg)
	}
	if verr := cfg.Validate(); verr != nil {
		t.Fatal(verr)
	}
	out := &outageStore{Store: store.NewMemory()}
	bl, err := blob.NewDisk(cfg.Files.Dir, testNamer(t))
	if err != nil {
		t.Fatal(err)
	}
	var static fstest.MapFS
	if !o.noStatic {
		static = fstest.MapFS{
			"index.html":      {Data: []byte("<html><head><title>x</title></head><body></body></html>")},
			"assets/app-1.js": {Data: []byte(strings.Repeat("console.log('compressible');\n", 200))},
			"favicon.svg":     {Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)},
			"config.json":     {Data: []byte(`{"apiUrl":null}`)},
		}
	}
	opts := Options{Config: cfg, Store: out, Blobs: bl, Bus: &events.Bus{}, Metrics: metrics.New(), BaseURL: base}
	if static != nil {
		opts.Static = static
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	srv.detachedRetries = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	if o.grace > 0 {
		srv.minTransferGrace = o.grace
	}
	h := &checker{run: c, next: srv}
	// Cleanups run last-registered first: the server stops (and its
	// handlers finish) before the collected mismatches are reported.
	t.Cleanup(func() { h.report(t) })
	t.Cleanup(func() {
		if err := sink.Close(); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(srv.Close)
	ts.Config.Handler = h
	ts.Start()
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	e := &env{t: t, ts: ts, srv: srv, st: out, blobs: bl, audit: &syncBuf{}, client: &http.Client{Transport: testTransport, Jar: jar, CheckRedirect: noFollow}}
	return &cenv{env: e, h: h, out: out, sink: sink}
}

// browser returns a client with its own cookie jar (no redirects followed).
func (x *cenv) browser() *env {
	jar, _ := cookiejar.New(nil)
	c := *x.env
	c.client = &http.Client{Transport: testTransport, Jar: jar, CheckRedirect: noFollow}
	return &c
}

// location returns the absolute URL a redirect points to.
func location(t *testing.T, base string, r resp) string {
	t.Helper()
	if r.status < 300 || r.status > 399 {
		t.Fatalf("want a redirect, got %d %s", r.status, r.body)
	}
	b, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u, err := b.Parse(r.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

// callbackURL runs the mock sign-in up to the callback and returns the
// callback URL (the browser holds the login-flow cookie).
func (x *cenv) callbackURL(t *testing.T, b *env, email string) string {
	t.Helper()
	authURL, err := url.Parse(location(t, x.ts.URL, b.raw("GET", "/auth/login?next=/dashboard", nil, "")))
	if err != nil {
		t.Fatal(err)
	}
	q := authURL.Query()
	form := url.Values{"email": {email}, "name": {"Tester"}, "verified": {"1"},
		"redirect_uri": {q.Get("redirect_uri")}, "state": {q.Get("state")}, "nonce": {q.Get("nonce")}, "code_challenge": {q.Get("code_challenge")}}
	req := newRequest(t, "POST", authURL.String(), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return location(t, x.ts.URL, fetch(t, b.client, req))
}

// signIn returns a browser signed in as email.
func (x *cenv) signIn(t *testing.T, email string) *env {
	t.Helper()
	b := x.browser()
	req := newRequest(t, "GET", x.callbackURL(t, b, email), nil)
	if r := fetch(t, b.client, req); r.status != http.StatusSeeOther {
		t.Fatalf("sign-in as %s: %d %s", email, r.status, r.body)
	}
	return b
}

// call is one request of a scenario.
type call struct {
	method, path string
	body         []byte
	ct           string
	hdr          []string // name, value pairs; "" deletes
	from         *env     // the browser (cookies); nil: anonymous
}

func jsonCall(method, path string, v any, hdr ...string) call {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return call{method: method, path: path, body: b, ct: "application/json", hdr: hdr}
}

func (c call) with(hdr ...string) call {
	c.hdr = append(slices.Clone(c.hdr), hdr...)
	return c
}

func (x *cenv) send(c call) resp {
	x.t.Helper()
	e := x.env
	if c.from != nil {
		e = c.from
	}
	var body []byte
	if c.body != nil {
		body = c.body
	}
	return e.raw(c.method, c.path, body, c.ct, c.hdr...)
}

// direct serves req through the checked handler without a network hop
// (for a chosen client address or a slow body).
func (x *cenv) direct(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	x.h.ServeHTTP(rec, req)
	return rec
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b64u.EncodeToString(b)
}

func randomToken() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return b64u.EncodeToString(b)
}

func (x *cenv) mustJSON(r resp, want int, v any) {
	x.t.Helper()
	if r.status != want {
		x.t.Fatalf("want %d, got %d %s", want, r.status, r.body)
	}
	if v != nil {
		r.json(v)
	}
}

func (x *cenv) secret(from *env, extra map[string]any, hdr ...string) createSecretResp {
	x.t.Helper()
	b := map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "receipt": true}
	for k, v := range extra {
		b[k] = v
	}
	if from == nil && len(hdr) == 0 {
		hdr = bearer() // creating needs a sign-in or an API token
	}
	c := jsonCall("POST", "/api/secrets", b, hdr...)
	c.from = from
	var out createSecretResp
	x.mustJSON(x.send(c), http.StatusCreated, &out)
	return out
}

const fileLen = 32

func (x *cenv) fileSecret(oneTime bool) createSecretResp {
	return x.secret(nil, map[string]any{"hasFile": true, "fileSize": fileLen, "oneTime": oneTime})
}

func uploadCall(id, token string) call {
	return call{method: "PUT", path: "/api/secrets/" + id + "/file", body: bytes.Repeat([]byte{7}, fileLen),
		ct: "application/octet-stream", hdr: []string{"X-Upload-Token", token}}
}

// uploaded returns an uploaded, opened file secret and its download token.
func (x *cenv) uploaded(oneTime bool) (string, string) {
	x.t.Helper()
	s := x.fileSecret(oneTime)
	x.mustJSON(x.send(uploadCall(s.ID, *s.UploadToken)), http.StatusNoContent, nil)
	var o openResp
	x.mustJSON(x.send(call{method: "POST", path: "/api/secrets/" + s.ID + "/open"}), http.StatusOK, &o)
	return s.ID, *o.DownloadToken
}

type createdRequest struct {
	ID          string `json:"id"`
	ManageToken string `json:"manageToken"`
}

func (x *cenv) request(from *env) createdRequest {
	x.t.Helper()
	c := jsonCall("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": envelope(false, 40),
		"expiresIn": 86400, "responseExpiresIn": 3600})
	if from == nil {
		c.hdr = bearer()
	}
	c.from = from
	var out createdRequest
	x.mustJSON(x.send(c), http.StatusCreated, &out)
	return out
}

func respondCall(id string, keyVersion int) call {
	return jsonCall("POST", "/api/requests/"+id+"/response", map[string]any{"ciphertext": envelope(false, 64),
		"ephemeralPublicKey": replyKeyMaterial(), "keyVersion": keyVersion}, replyAuth()...)
}

// restricted creates a secret for a recipient outside the sign-in domains
// (so email codes apply) and returns its ID.
func (x *cenv) restricted(recipient string) string {
	return x.secret(nil, map[string]any{"recipient": recipient}, bearer()...).ID
}

// emailCode asks for a code for a restricted secret and reads it from the
// fake mail server.
func (x *cenv) emailCode(id, email string) string {
	x.t.Helper()
	x.mustJSON(x.send(jsonCall("POST", "/api/secrets/"+id+"/code", map[string]any{"email": email})), http.StatusAccepted, nil)
	x.mails++
	msgs := x.sink.Wait(x.mails, 5*time.Second)
	if len(msgs) < x.mails {
		x.t.Fatalf("want %d mails, have %d", x.mails, len(msgs))
	}
	m := codeRE.FindStringSubmatch(msgs[x.mails-1].Text)
	if m == nil {
		x.t.Fatalf("no code in %q", msgs[x.mails-1].Text)
	}
	return m[1]
}

const outsider = "carol@partner.org" // restricted recipient who cannot sign in

// opCase: a valid call of an operation and its success status.
type opCase struct {
	op   string
	ok   int
	prep func(x *cenv, user *env) call
}

var contractCases = []opCase{
	{"getLivez", 200, func(*cenv, *env) call { return call{method: "GET", path: "/livez"} }},
	{"getHealthz", 200, func(*cenv, *env) call { return call{method: "GET", path: "/healthz"} }},
	{"getReadyz", 200, func(*cenv, *env) call { return call{method: "GET", path: "/readyz"} }},
	{"getMetrics", 200, func(*cenv, *env) call { return call{method: "GET", path: "/metrics"} }},
	{"getConfig", 200, func(*cenv, *env) call { return call{method: "GET", path: "/api/config"} }},
	{"getMe", 200, func(_ *cenv, u *env) call { return call{method: "GET", path: "/api/me", from: u} }},
	{"createSecret", 201, func(*cenv, *env) call {
		return jsonCall("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "receipt": true}, bearer()...)
	}},
	{"getSecretStatus", 200, func(x *cenv, _ *env) call {
		return call{method: "GET", path: "/api/secrets/" + x.secret(nil, nil).ID}
	}},
	{"deleteSecretByUploadToken", 204, func(x *cenv, _ *env) call {
		s := x.fileSecret(true)
		return call{method: "DELETE", path: "/api/secrets/" + s.ID, hdr: []string{"X-Upload-Token", *s.UploadToken}}
	}},
	{"openSecret", 200, func(x *cenv, _ *env) call {
		return call{method: "POST", path: "/api/secrets/" + x.secret(nil, nil).ID + "/open"}
	}},
	{"requestEmailCode", 202, func(x *cenv, _ *env) call {
		return jsonCall("POST", "/api/secrets/"+x.secret(nil, nil).ID+"/code", map[string]any{"email": outsider})
	}},
	{"verifyEmailCode", 204, func(x *cenv, _ *env) call {
		id := x.restricted(outsider)
		return jsonCall("POST", "/api/secrets/"+id+"/code/verify", map[string]any{"email": outsider, "code": x.emailCode(id, outsider)})
	}},
	{"uploadSecretFile", 204, func(x *cenv, _ *env) call {
		s := x.fileSecret(true)
		return uploadCall(s.ID, *s.UploadToken)
	}},
	{"downloadSecretFile", 200, func(x *cenv, _ *env) call {
		id, tok := x.uploaded(true)
		return call{method: "GET", path: "/api/secrets/" + id + "/file", hdr: []string{"X-Download-Token", tok}}
	}},
	{"headSecretFile", 200, func(x *cenv, _ *env) call {
		id, tok := x.uploaded(false)
		return call{method: "HEAD", path: "/api/secrets/" + id + "/file", hdr: []string{"X-Download-Token", tok}}
	}},
	{"getReceipt", 200, func(x *cenv, _ *env) call {
		return call{method: "GET", path: "/api/receipts", hdr: []string{"X-Receipt-Token", *x.secret(nil, nil).ReceiptToken}}
	}},
	{"revokeByReceipt", 204, func(x *cenv, _ *env) call {
		return call{method: "DELETE", path: "/api/receipts", hdr: []string{"X-Receipt-Token", *x.secret(nil, nil).ReceiptToken}}
	}},
	{"createRequest", 201, func(*cenv, *env) call {
		return jsonCall("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": envelope(false, 40),
			"note": envelope(false, 40), "expiresIn": 86400, "responseExpiresIn": 3600, "notify": false}, bearer()...)
	}},
	{"getRequest", 200, func(x *cenv, u *env) call {
		return call{method: "GET", path: "/api/requests/" + x.request(u).ID, hdr: replyAuth()}
	}},
	{"respondToRequest", 201, func(x *cenv, _ *env) call { return respondCall(x.request(nil).ID, 1) }},
	{"getRequestResponse", 200, func(x *cenv, _ *env) call {
		rq := x.request(nil)
		x.mustJSON(x.send(respondCall(rq.ID, 1)), http.StatusCreated, nil)
		return call{method: "GET", path: "/api/requests/" + rq.ID + "/response", hdr: []string{"X-Request-Token", rq.ManageToken}}
	}},
	{"cancelRequest", 204, func(x *cenv, _ *env) call {
		rq := x.request(nil)
		return call{method: "DELETE", path: "/api/requests/" + rq.ID, hdr: []string{"X-Request-Token", rq.ManageToken}}
	}},
	{"replaceRequestKey", 204, func(x *cenv, _ *env) call {
		rq := x.request(nil)
		return jsonCall("PUT", "/api/requests/"+rq.ID+"/key", map[string]any{"publicKey": requestKey()}, "X-Request-Token", rq.ManageToken)
	}},
	{"listMySecrets", 200, func(x *cenv, u *env) call {
		x.secret(u, nil)
		return call{method: "GET", path: "/api/me/secrets", from: u}
	}},
	{"revokeMySecret", 204, func(x *cenv, u *env) call {
		return call{method: "DELETE", path: "/api/me/secrets/" + x.secret(u, nil).ID, from: u}
	}},
	{"listMyRequests", 200, func(x *cenv, u *env) call {
		x.request(u)
		return call{method: "GET", path: "/api/me/requests", from: u}
	}},
	{"cancelMyRequest", 204, func(x *cenv, u *env) call {
		return call{method: "DELETE", path: "/api/me/requests/" + x.request(u).ID, from: u}
	}},
	{"authLogin", 302, func(*cenv, *env) call { return call{method: "GET", path: "/auth/login?next=/dashboard"} }},
	{"authCallback", 303, func(x *cenv, _ *env) call {
		b := x.browser()
		u, err := url.Parse(x.callbackURL(x.t, b, "dave@example.com"))
		if err != nil {
			x.t.Fatal(err)
		}
		return call{method: "GET", path: u.RequestURI(), from: b}
	}},
	{"authLogout", 200, func(x *cenv, _ *env) call {
		return call{method: "POST", path: "/auth/logout", from: x.signIn(x.t, "erin@example.com")}
	}},
	{"getBrandingFile", 200, func(*cenv, *env) call { return call{method: "GET", path: "/branding/logo.svg"} }},
	{"getCreatePage", 200, func(*cenv, *env) call { return call{method: "GET", path: "/"} }},
	{"getPage", 200, func(*cenv, *env) call { return call{method: "GET", path: "/receipt"} }},
	{"getSecretPage", 200, func(*cenv, *env) call { return call{method: "GET", path: "/s/" + randomID()} }},
	{"getRespondPage", 200, func(*cenv, *env) call { return call{method: "GET", path: "/r/" + randomID()} }},
	{"getInboxPage", 200, func(*cenv, *env) call { return call{method: "GET", path: "/inbox/" + randomID()} }},
	{"getAsset", 200, func(*cenv, *env) call { return call{method: "GET", path: "/assets/app-1.js"} }},
	{"getFavicon", 200, func(*cenv, *env) call { return call{method: "GET", path: "/favicon.svg"} }},
	{"getRuntimeConfig", 200, func(*cenv, *env) call { return call{method: "GET", path: "/config.json"} }},
}

// contractAllowlist: documented statuses the test does not provoke, with
// the reason. "*" matches every operation.
var contractAllowlist = map[string]string{
	"*/500": "handler failures and panics (the recoverer) cannot be provoked through the API; " +
		"TestPanicBeforeHeadersIs500 and TestCorruptRecordIs500Once cover the 500 paths",
	"revokeMySecret/409": "only when the secret disappears between the ownership check and the delete (a race)",
}

func allowlisted(op string, status int) bool {
	s := "/" + strconv.Itoa(status)
	return contractAllowlist[op+s] != "" || contractAllowlist["*"+s] != ""
}

func casesWhere(pred func(o *specOp) bool, ops map[string]*specOp) []opCase {
	var out []opCase
	for _, c := range contractCases {
		if pred(ops[c.op]) {
			out = append(out, c)
		}
	}
	return out
}

func documents(o *specOp, status int) bool { return o.op.Responses.Status(status) != nil }

func isAPI(o *specOp) bool { return strings.HasPrefix(o.path, "/api/") }

func hasJSONBody(o *specOp) bool {
	return o.op.RequestBody != nil && o.op.RequestBody.Value.Content.Get("application/json") != nil
}

// expect fails unless r has the status (and, if given, the error code).
func expect(t *testing.T, op string, r resp, status int, code string) {
	t.Helper()
	if r.status != status || (code != "" && len(r.body) > 0 && errCode(r) != code) {
		t.Errorf("%s: want %d %s, got %d %s", op, status, code, r.status, r.body)
	}
}

// TestOpenAPIContract drives every operation through its documented
// statuses against in-process servers and validates each exchange.
func TestOpenAPIContract(t *testing.T) {
	t.Parallel()

	doc := openapiDoc(t)
	run := &contractRun{doc: doc, ops: specOps(doc), hit: map[string]map[int]int{}}
	ops := map[string]*specOp{}
	for _, o := range run.ops {
		ops[o.id] = o
	}
	for _, c := range contractCases {
		if ops[c.op] == nil {
			t.Fatalf("contractCases: no operation %s in the spec", c.op)
		}
	}
	scenarios := contractScenarios(run, ops)
	var finished atomic.Int32
	// Runs after every (parallel) scenario has finished.
	t.Cleanup(func() {
		if t.Failed() || int(finished.Load()) != len(scenarios) {
			return // coverage is only meaningful for a complete, passing run
		}
		run.checkCoverage(t)
	})
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()
			sc.run(t)
			finished.Add(1)
		})
	}
}

func (c *contractRun) checkCoverage(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	used := map[string]bool{}
	documented, exercised := 0, 0
	for _, o := range c.ops {
		documented += len(o.statuses())
		for _, st := range o.statuses() {
			if c.hit[o.id][st] > 0 {
				exercised++
			}
		}
		if len(c.hit[o.id]) == 0 {
			t.Errorf("coverage: operation %s (%s %s) was never exercised", o.id, o.method, o.path)
			continue
		}
		for _, s := range o.statuses() {
			key := o.id + "/" + strconv.Itoa(s)
			switch {
			case c.hit[o.id][s] > 0:
				if contractAllowlist[key] != "" {
					t.Errorf("coverage: %s is exercised now; remove it from contractAllowlist", key)
				}
			case allowlisted(o.id, s):
				used[key] = true
			default:
				t.Errorf("coverage: %s (%s %s) never answered its documented %d (provoke it, or add %q to contractAllowlist with a reason)",
					o.id, o.method, o.path, s, key)
			}
		}
	}
	t.Logf("coverage: %d operations, %d documented statuses, %d exercised, %d allowlisted",
		len(c.ops), documented, exercised, len(used))
	for k := range contractAllowlist {
		if !strings.HasPrefix(k, "*/") && !used[k] {
			t.Errorf("coverage: contractAllowlist entry %q matches no unexercised documented status", k)
		}
	}
}

type scenario struct {
	name string
	run  func(t *testing.T)
}

func contractScenarios(run *contractRun, ops map[string]*specOp) []scenario {
	// each runs one loop over the cases matching pred in a fresh server
	loop := func(name string, o cenvOpts, pred func(*specOp) bool, fn func(t *testing.T, x *cenv, u *env, c opCase)) scenario {
		return scenario{name, func(t *testing.T) {
			x := run.newEnv(t, o)
			u := x.signIn(t, "alice@example.com")
			for _, c := range casesWhere(pred, ops) {
				fn(t, x, u, c)
			}
		}}
	}
	all := func(*specOp) bool { return true }
	return []scenario{
		loop("success", cenvOpts{}, all, func(t *testing.T, x *cenv, u *env, c opCase) {
			expect(t, c.op, x.send(c.prep(x, u)), c.ok, "")
		}),
		loop("csrf", cenvOpts{}, func(o *specOp) bool { return isAPI(o) && o.method != "GET" && o.method != "HEAD" },
			func(t *testing.T, x *cenv, u *env, c opCase) {
				expect(t, c.op, x.send(c.prep(x, u).with("X-Hush-Client", "")), http.StatusForbidden, "forbidden")
			}),
		loop("bad-bearer", cenvOpts{}, isAPI, func(t *testing.T, x *cenv, u *env, c opCase) {
			expect(t, c.op, x.send(c.prep(x, u).with("Authorization", "Bearer not-a-token")), http.StatusUnauthorized, "unauthorized")
		}),
		loop("bad-json", cenvOpts{}, hasJSONBody, func(t *testing.T, x *cenv, u *env, c opCase) {
			cl := c.prep(x, u)
			cl.body = []byte(`{"unknown":1}`)
			expect(t, c.op, x.send(cl), http.StatusBadRequest, "bad_request")
		}),
		loop("too-large", cenvOpts{}, hasJSONBody, func(t *testing.T, x *cenv, u *env, c opCase) {
			cl := c.prep(x, u)
			cl.body = []byte(`{"ciphertext":"` + strings.Repeat("A", 2<<20) + `"}`)
			expect(t, c.op, x.send(cl), http.StatusRequestEntityTooLarge, "too_large")
		}),
		loop("content-type", cenvOpts{}, hasJSONBody, func(t *testing.T, x *cenv, u *env, c opCase) {
			cl := c.prep(x, u)
			cl.ct = "text/plain"
			expect(t, c.op, x.send(cl), http.StatusUnsupportedMediaType, "bad_request")
		}),
		loop("unknown-id-or-token", cenvOpts{}, func(o *specOp) bool {
			return isAPI(o) && documents(o, 404) && (strings.Contains(o.path, "{id}") || o.path == "/api/receipts")
		},
			func(t *testing.T, x *cenv, u *env, c opCase) {
				cl := c.prep(x, u)
				segs := strings.Split(cl.path, "/")
				for i, s := range ops[c.op].segs {
					if s == "{id}" {
						segs[i+1] = randomID()
					}
				}
				cl.path = strings.Join(segs, "/")
				for i := 0; i+1 < len(cl.hdr); i += 2 {
					if strings.HasSuffix(cl.hdr[i], "-Token") {
						cl.hdr[i+1] = randomToken()
					}
				}
				switch c.op {
				case "requestEmailCode": // never tells (404 only with email codes off)
					expect(t, c.op, x.send(cl), http.StatusAccepted, "")
				case "verifyEmailCode": // indistinguishable from a wrong code
					expect(t, c.op, x.send(cl), http.StatusForbidden, "invalid_code")
				default:
					expect(t, c.op, x.send(cl), http.StatusNotFound, "not_found")
				}
			}),
		outageScenario(run, ops, "store-down", storeDown, 503),
		outageScenario(run, ops, "store-full", storeFull, 507),
		{"rate-limited", func(t *testing.T) { rateLimitedScenario(t, run, ops) }},
		{"secrets", func(t *testing.T) { secretScenarios(t, run) }},
		{"files", func(t *testing.T) { fileScenarios(t, run) }},
		{"slow-upload", func(t *testing.T) { slowUploadScenario(t, run) }},
		{"requests", func(t *testing.T) { requestScenarios(t, run) }},
		{"read-only", func(t *testing.T) { readOnlyScenario(t, run) }},
		{"quotas", func(t *testing.T) { quotaScenario(t, run) }},
		{"features-off", func(t *testing.T) { featuresOffScenario(t, run) }},
		{"auth", func(t *testing.T) { authScenarios(t, run) }},
		{"identity-provider-down", func(t *testing.T) { idpDownScenario(t, run) }},
		{"draining", func(t *testing.T) { drainingScenario(t, run) }},
		{"static", func(t *testing.T) { staticScenarios(t, run, ops) }},
		{"no-ui", func(t *testing.T) { noUIScenario(t, run) }},
		{"frontend-url", func(t *testing.T) { frontendScenario(t, run) }},
	}
}

// outageScenario prepares a valid call of every operation documenting
// status, then breaks the store and sends them.
func outageScenario(run *contractRun, ops map[string]*specOp, name string, mode int32, status int) scenario {
	return scenario{name, func(t *testing.T) {
		x := run.newEnv(t, cenvOpts{})
		u := x.signIn(t, "alice@example.com")
		type prepared struct {
			op string
			c  call
		}
		var calls []prepared
		// readyz's 503 means draining; it never touches the store.
		for _, c := range casesWhere(func(o *specOp) bool { return documents(o, status) && o.id != "getReadyz" }, ops) {
			calls = append(calls, prepared{c.op, c.prep(x, u)})
		}
		x.out.mode.Store(mode)
		for _, p := range calls {
			r := x.send(p.c)
			if r.status != status {
				t.Errorf("%s with the store %s: want %d, got %d %s", p.op, name, status, r.status, r.body)
			}
			if status == http.StatusServiceUnavailable && r.header.Get("Retry-After") == "" {
				t.Errorf("%s: 503 without Retry-After", p.op)
			}
		}
	}}
}

func rateLimitedScenario(t *testing.T, run *contractRun, ops map[string]*specOp) {
	x := run.newEnv(t, cenvOpts{mutate: func(c *config.Config) {
		c.RateLimit = config.RateLimit{Enabled: true, PerMinute: 1, Burst: 1, RequestsPerMinute: 1, RequestsBurst: 1,
			MaxTrackedClients: 1000, PrefixMultiplier: 1}
	}})
	x.send(call{method: "GET", path: "/api/config"}) // spends the budget
	for _, o := range run.ops {
		if !documents(o, http.StatusTooManyRequests) {
			continue
		}
		req := httptest.NewRequestWithContext(t.Context(), o.method, strings.ReplaceAll(exampleTarget(o), "abcdefgh12345678", randomID()), nil)
		req.Header.Set("X-Hush-Client", "1")
		if !strings.HasPrefix(o.path, "/api/") && !strings.HasPrefix(o.path, "/auth/") {
			// Probes are limited only for clients that are neither
			// loopback nor trusted proxies.
			req.RemoteAddr = "192.0.2.7:4321"
			x.direct(req.Clone(t.Context()))
		}
		r := x.send(call{method: o.method, path: req.URL.Path})
		if req.RemoteAddr == "192.0.2.7:4321" {
			rec := x.direct(req)
			r = resp{status: rec.Code, body: rec.Body.Bytes(), header: rec.Header()}
		}
		expect(t, o.id, r, http.StatusTooManyRequests, "rate_limited")
		if r.header.Get("Retry-After") == "" {
			t.Errorf("%s: 429 without Retry-After", o.id)
		}
	}
}

func secretScenarios(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{})
	// Restricted recipients: sign-in or email code (DESIGN §4.5).
	id := x.restricted("bob@example.com")
	expect(t, "openSecret", x.send(call{method: "POST", path: "/api/secrets/" + id + "/open"}), http.StatusUnauthorized, "recipient_required")
	alice := x.signIn(t, "alice@example.com")
	expect(t, "openSecret", x.send(call{method: "POST", path: "/api/secrets/" + id + "/open", from: alice}), http.StatusForbidden, "not_recipient")
	bob := x.signIn(t, "bob@example.com")
	expect(t, "openSecret", x.send(call{method: "POST", path: "/api/secrets/" + id + "/open", from: bob}), http.StatusOK, "")

	// An email code: a wrong one, then the grant cookie opens the secret.
	id = x.restricted(outsider)
	b := x.browser()
	code := x.emailCode(id, outsider)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	verify := func(code string) call {
		c := jsonCall("POST", "/api/secrets/"+id+"/code/verify", map[string]any{"email": outsider, "code": code})
		c.from = b
		return c
	}
	expect(t, "verifyEmailCode", x.send(verify(wrong)), http.StatusForbidden, "invalid_code")
	expect(t, "verifyEmailCode", x.send(verify(code)), http.StatusNoContent, "")
	expect(t, "getSecretStatus", x.send(call{method: "GET", path: "/api/secrets/" + id, from: b}), http.StatusOK, "")
	expect(t, "openSecret", x.send(call{method: "POST", path: "/api/secrets/" + id + "/open", from: b}), http.StatusOK, "")

	// A file secret cannot be opened before its upload.
	f := x.fileSecret(true)
	expect(t, "openSecret", x.send(call{method: "POST", path: "/api/secrets/" + f.ID + "/open"}), http.StatusConflict, "not_ready")

	// Revoking twice.
	s := x.secret(nil, nil)
	rv := call{method: "DELETE", path: "/api/receipts", hdr: []string{"X-Receipt-Token", *s.ReceiptToken}}
	expect(t, "revokeByReceipt", x.send(rv), http.StatusNoContent, "")
	expect(t, "revokeByReceipt", x.send(rv), http.StatusConflict, "conflict")
	mine := call{method: "DELETE", path: "/api/me/secrets/" + x.secret(alice, nil).ID, from: alice}
	expect(t, "revokeMySecret", x.send(mine), http.StatusNoContent, "")
	expect(t, "revokeMySecret", x.send(mine), http.StatusNotFound, "not_found") // gone: 404, not 409
}

func fileScenarios(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{})
	// Retrying a finished upload, and one that another attempt holds.
	s := x.fileSecret(true)
	up := uploadCall(s.ID, *s.UploadToken)
	expect(t, "uploadSecretFile", x.send(up), http.StatusNoContent, "")
	expect(t, "uploadSecretFile", x.send(up), http.StatusConflict, "already_uploaded")
	s = x.fileSecret(true)
	mutateSecret(t, x.env, s.ID, func(sr *secretRec) {
		sr.FileState, sr.UploadAttempt, sr.UploadProgress = fileUploading, "elsewhere", time.Now().UTC()
	})
	r := x.send(uploadCall(s.ID, *s.UploadToken))
	expect(t, "uploadSecretFile", r, http.StatusConflict, "upload_in_progress")
	if r.header.Get("Retry-After") == "" {
		t.Error("upload_in_progress without Retry-After")
	}
	// A body shorter than the declared size.
	s = x.fileSecret(true)
	short := uploadCall(s.ID, *s.UploadToken)
	short.body = short.body[:fileLen-1]
	expect(t, "uploadSecretFile", x.send(short), http.StatusBadRequest, "bad_request")

	// A multi-view file whose upload is being redone.
	id, tok := x.uploaded(false)
	mutateSecret(t, x.env, id, func(sr *secretRec) { sr.FileState = fileUploading })
	for _, m := range []string{"GET", "HEAD"} {
		r := x.send(call{method: m, path: "/api/secrets/" + id + "/file", hdr: []string{"X-Download-Token", tok}})
		expect(t, m+" file", r, http.StatusConflict, map[string]string{"GET": "not_ready"}[m])
	}
}

func slowUploadScenario(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{grace: 10 * time.Millisecond, mutate: func(c *config.Config) { c.Limits.MinTransferBytesPerSec = 1 << 30 }})
	s := x.fileSecret(true)
	req := httptest.NewRequestWithContext(t.Context(), "PUT", "/api/secrets/"+s.ID+"/file",
		&slowReader{r: bytes.NewReader(bytes.Repeat([]byte{7}, fileLen)), pause: 15 * time.Millisecond})
	req.ContentLength = fileLen
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Hush-Client", "1")
	req.Header.Set("X-Upload-Token", *s.UploadToken)
	if rec := x.direct(req); rec.Code != http.StatusRequestTimeout {
		t.Errorf("uploadSecretFile: want 408, got %d %s", rec.Code, rec.Body)
	}
}

func requestScenarios(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{})
	rq := x.request(nil)
	// Without the reply token, or with a wrong one, the request is as unknown as a missing one.
	wrongToken := []string{"X-Reply-Token", b64u.EncodeToString(make([]byte, replyTokenSize))}
	expect(t, "getRequest", x.send(call{method: "GET", path: "/api/requests/" + rq.ID}), http.StatusNotFound, "not_found")
	expect(t, "getRequest", x.send(call{method: "GET", path: "/api/requests/" + rq.ID, hdr: wrongToken}), http.StatusNotFound, "not_found")
	expect(t, "getRequest", x.send(call{method: "GET", path: "/api/requests/" + randomID(), hdr: replyAuth()}), http.StatusNotFound, "not_found")
	expect(t, "respondToRequest", x.send(respondCall(rq.ID, 1).with("X-Reply-Token", "")), http.StatusNotFound, "not_found")
	expect(t, "respondToRequest", x.send(respondCall(rq.ID, 1).with(wrongToken...)), http.StatusNotFound, "not_found")
	expect(t, "respondToRequest", x.send(respondCall(rq.ID, 2)), http.StatusPreconditionFailed, "key_changed")
	expect(t, "respondToRequest", x.send(respondCall(rq.ID, 1)), http.StatusCreated, "")
	expect(t, "respondToRequest", x.send(respondCall(rq.ID, 1)), http.StatusConflict, "conflict")
	expect(t, "replaceRequestKey", x.send(jsonCall("PUT", "/api/requests/"+rq.ID+"/key", map[string]any{"publicKey": requestKey()},
		"X-Request-Token", rq.ManageToken)), http.StatusConflict, "conflict")
	rq = x.request(nil)
	cancel := call{method: "DELETE", path: "/api/requests/" + rq.ID, hdr: []string{"X-Request-Token", rq.ManageToken}}
	expect(t, "cancelRequest", x.send(cancel), http.StatusNoContent, "")
	expect(t, "cancelRequest", x.send(cancel), http.StatusConflict, "conflict")
	alice := x.signIn(t, "alice@example.com")
	mine := call{method: "DELETE", path: "/api/me/requests/" + x.request(alice).ID, from: alice}
	expect(t, "cancelMyRequest", x.send(mine), http.StatusNoContent, "")
	expect(t, "cancelMyRequest", x.send(mine), http.StatusConflict, "conflict")
}

func readOnlyScenario(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{mutate: func(c *config.Config) { c.ReadOnly = true }})
	for _, c := range []struct {
		op string
		c  call
	}{
		{"createSecret", jsonCall("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600}, bearer()...)},
		{"uploadSecretFile", uploadCall(randomID(), randomToken())},
		{"createRequest", jsonCall("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600}, bearer()...)},
		{"respondToRequest", respondCall(randomID(), 1)},
		{"replaceRequestKey", jsonCall("PUT", "/api/requests/"+randomID()+"/key", map[string]any{"publicKey": requestKey()}, "X-Request-Token", randomToken())},
	} {
		expect(t, c.op, x.send(c.c), http.StatusForbidden, "read_only")
	}
}

func quotaScenario(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{mutate: func(c *config.Config) {
		c.Limits.BytesPerIPPerHour, c.Limits.BytesPerIPv6PrefixPerHour = 300, 300
		c.Limits.MaxLiveRequestsPerOwner = 1
	}})
	rq := x.request(nil)
	expect(t, "createRequest", x.send(jsonCall("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(),
		"expiresIn": 86400, "responseExpiresIn": 3600}, bearer()...)), http.StatusTooManyRequests, "quota_exceeded")
	big := envelope(false, 400)
	expect(t, "createSecret", x.send(jsonCall("POST", "/api/secrets", map[string]any{"ciphertext": big, "expiresIn": 3600}, bearer()...)),
		http.StatusTooManyRequests, "quota_exceeded")
	expect(t, "respondToRequest", x.send(jsonCall("POST", "/api/requests/"+rq.ID+"/response", map[string]any{"ciphertext": big,
		"ephemeralPublicKey": replyKeyMaterial(), "keyVersion": 1}, replyAuth()...)), http.StatusTooManyRequests, "quota_exceeded")
}

func featuresOffScenario(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{mutate: func(c *config.Config) {
		c.Requests.Enabled = false
		c.RestrictedRecipients.EmailCodes = false
	}})
	expect(t, "createRequest", x.send(jsonCall("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(),
		"expiresIn": 86400, "responseExpiresIn": 3600}, bearer()...)), http.StatusNotFound, "not_found")
	id := x.secret(nil, nil).ID
	expect(t, "requestEmailCode", x.send(jsonCall("POST", "/api/secrets/"+id+"/code", map[string]any{"email": outsider})), http.StatusNotFound, "not_found")
	expect(t, "verifyEmailCode", x.send(jsonCall("POST", "/api/secrets/"+id+"/code/verify", map[string]any{"email": outsider, "code": "123456"})),
		http.StatusNotFound, "not_found")
}

func authScenarios(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{})
	// No login-flow cookie.
	expect(t, "authCallback", x.send(call{method: "GET", path: "/auth/callback?code=x&state=y"}), http.StatusBadRequest, "")
	// The identity provider reports an error.
	b := x.browser()
	login, err := url.Parse(location(t, x.ts.URL, b.raw("GET", "/auth/login", nil, "")))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "authCallback", x.send(call{method: "GET", path: "/auth/callback?error=access_denied&state=" + url.QueryEscape(login.Query().Get("state")), from: b}),
		http.StatusUnauthorized, "")
	// An account outside auth.allowed_domains.
	b = x.browser()
	u, err := url.Parse(x.callbackURL(t, b, "mallory@elsewhere.org"))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "authCallback", x.send(call{method: "GET", path: u.RequestURI(), from: b}), http.StatusForbidden, "")
	// Sign-out: a form post (same Origin), and neither header nor Origin.
	s := x.signIn(t, "frank@example.com")
	expect(t, "authLogout", x.send(call{method: "POST", path: "/auth/logout", from: s, hdr: []string{"X-Hush-Client", "", "Origin", x.ts.URL}}),
		http.StatusSeeOther, "")
	expect(t, "authLogout", x.send(call{method: "POST", path: "/auth/logout", hdr: []string{"X-Hush-Client", ""}}), http.StatusForbidden, "")
}

func idpDownScenario(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{mutate: func(c *config.Config) {
		c.Addr = "127.0.0.1:1337"
		c.Auth.Mock = false
		c.Auth.Issuer, c.Auth.ClientID, c.Auth.ClientSecret = "http://127.0.0.1:1", "hush", "secret"
	}})
	expect(t, "authLogin", x.send(call{method: "GET", path: "/auth/login"}), http.StatusBadGateway, "")
	expect(t, "authCallback", x.send(call{method: "GET", path: "/auth/callback?code=x&state=y"}), http.StatusBadGateway, "")
}

func drainingScenario(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{})
	x.srv.SetNotReady()
	r := x.send(call{method: "GET", path: "/readyz"})
	expect(t, "getReadyz", r, http.StatusServiceUnavailable, "unavailable")
}

// staticScenarios: conditional and range requests on every page and file.
func staticScenarios(t *testing.T, run *contractRun, ops map[string]*specOp) {
	x := run.newEnv(t, cenvOpts{})
	u := x.signIn(t, "alice@example.com")
	for _, c := range casesWhere(func(o *specOp) bool { return documents(o, http.StatusPartialContent) }, ops) {
		cl := c.prep(x, u).with("Accept-Encoding", "identity")
		r := x.send(cl)
		etag := r.header.Get("ETag")
		if r.status != http.StatusOK || etag == "" {
			t.Errorf("%s: want 200 with an ETag, got %d %q", c.op, r.status, etag)
			continue
		}
		expect(t, c.op, x.send(cl.with("If-None-Match", etag)), http.StatusNotModified, "")
		expect(t, c.op, x.send(cl.with("If-Match", `"nope"`)), http.StatusPreconditionFailed, "")
		expect(t, c.op, x.send(cl.with("Range", "bytes=0-3")), http.StatusPartialContent, "")
		expect(t, c.op, x.send(cl.with("Range", "bytes=100000-100010")), http.StatusRequestedRangeNotSatisfiable, "")
		head := cl
		head.method = http.MethodHead
		expect(t, c.op, x.send(head), http.StatusOK, "")
		if c.op == "getAsset" || c.op == "getBrandingFile" {
			cl.path = cl.path[:strings.LastIndex(cl.path, "/")+1] + "missing.js"
			expect(t, c.op, x.send(cl), http.StatusNotFound, "")
		}
	}
}

func noUIScenario(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{noStatic: true})
	for _, c := range []struct{ op, path string }{
		{"getCreatePage", "/"}, {"getPage", "/help"}, {"getSecretPage", "/s/" + randomID()}, {"getRespondPage", "/r/" + randomID()},
		{"getInboxPage", "/inbox/" + randomID()}, {"getFavicon", "/favicon.svg"}, {"getRuntimeConfig", "/config.json"},
	} {
		expect(t, c.op, x.send(call{method: "GET", path: c.path}), http.StatusNotFound, "")
	}
}

func frontendScenario(t *testing.T, run *contractRun) {
	x := run.newEnv(t, cenvOpts{mutate: func(c *config.Config) { c.FrontendURL = "http://127.0.0.1:5173" }})
	for _, c := range []struct{ op, path string }{
		{"getCreatePage", "/"}, {"getPage", "/request"}, {"getSecretPage", "/s/" + randomID()},
		{"getRespondPage", "/r/" + randomID()}, {"getInboxPage", "/inbox/" + randomID()},
	} {
		r := x.send(call{method: "GET", path: c.path})
		expect(t, c.op, r, http.StatusFound, "")
		if loc := r.header.Get("Location"); !strings.HasPrefix(loc, "http://127.0.0.1:5173"+c.path) {
			t.Errorf("%s: Location %q", c.op, loc)
		}
	}
}
