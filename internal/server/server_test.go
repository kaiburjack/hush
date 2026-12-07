package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/HBTGmbH/hush/internal/audit"
	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/hushcrypto"
	"github.com/HBTGmbH/hush/internal/store"
)

type env struct {
	t      *testing.T
	ts     *httptest.Server
	srv    *Server
	st     store.Store
	blobs  blob.Store
	client *http.Client
	audit  *syncBuf
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) events() []events.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []events.Event
	sc := bufio.NewScanner(bytes.NewReader(s.b.Bytes()))
	for sc.Scan() {
		var e events.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			panic(fmt.Sprintf("audit line %q: %v", sc.Bytes(), err)) // the audit log is ours: always JSON
		}
		out = append(out, e)
	}
	return out
}
func (s *syncBuf) has(t events.Type) bool {
	for _, e := range s.events() {
		if e.Type == t {
			return true
		}
	}
	return false
}

func newEnv(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Dir = t.TempDir()
	cfg.RateLimit.Enabled = false
	ts := httptest.NewUnstartedServer(nil)
	t.Cleanup(ts.Close)
	base := "http://" + ts.Listener.Addr().String()
	if mutate != nil {
		mutate(&cfg)
	}
	if cfg.Auth.Mock && cfg.PublicURL == "" {
		cfg.PublicURL = base // auth.mock requires a loopback public_url
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	bl, err := blob.NewDisk(cfg.Files.Dir, testNamer(t))
	if err != nil {
		t.Fatal(err)
	}
	buf := &syncBuf{}
	bus := &events.Bus{}
	bus.Subscribe(audit.New(buf, true))
	static := fstest.MapFS{
		"index.html":      {Data: []byte("<html><head><title>x</title></head><body></body></html>")},
		"assets/app-1.js": {Data: []byte("console.log(1)")},
		"assets/big-2.js": {Data: []byte(strings.Repeat("console.log('compressible');\n", 200))},
		"favicon.svg":     {Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)},
	}
	srv, err := New(Options{Config: cfg, Store: st, Blobs: bl, Bus: bus, Static: static, BaseURL: base})
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv
	ts.Start()
	jar, _ := cookiejar.New(nil)
	return &env{t: t, ts: ts, srv: srv, st: st, blobs: bl, audit: buf, client: &http.Client{Transport: testTransport, Jar: jar}}
}

type resp struct {
	status int
	body   []byte
	header http.Header
	url    *url.URL // the final URL, after redirects
}

// writeTestFile writes a fixture file, failing the test on error.
func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// subMap returns m[key] as a JSON object, failing the test otherwise.
func subMap(t *testing.T, m map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := m[key].(map[string]any)
	if !ok {
		t.Fatalf("%s is %T, not an object", key, m[key])
	}
	return v
}

// newRequest builds a request bound to the test's context.
func newRequest(t *testing.T, method, target string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// fetch sends req with c and returns the response, read and closed.
func fetch(t *testing.T, c *http.Client, req *http.Request) resp {
	t.Helper()
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, rerr := io.ReadAll(res.Body)
	if err := errors.Join(rerr, res.Body.Close()); err != nil {
		t.Fatal(err)
	}
	return resp{status: res.StatusCode, body: b, header: res.Header, url: res.Request.URL}
}

// dialRaw opens a raw TCP connection to the test server; it is closed when
// the test ends (best effort: tests that close it themselves win).
func dialRaw(t *testing.T, e *env) net.Conn {
	t.Helper()
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", e.ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// writeRaw writes a formatted request (or part of one) to conn.
func writeRaw(t *testing.T, conn net.Conn, format string, args ...any) {
	t.Helper()
	if _, err := fmt.Fprintf(conn, format, args...); err != nil {
		t.Fatal(err)
	}
}

func (r resp) json(v any) {
	if err := json.Unmarshal(r.body, v); err != nil {
		panic(string(r.body))
	}
}

func (e *env) do(method, path string, body any, headers ...string) resp {
	e.t.Helper()
	var rd io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case []byte:
		rd, ct = bytes.NewReader(b), "application/octet-stream"
	default:
		j, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd, ct = bytes.NewReader(j), "application/json"
	}
	req := newRequest(e.t, method, e.ts.URL+path, rd)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if method != http.MethodGet {
		req.Header.Set("X-Hush-Client", "1")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i+1] == "" {
			req.Header.Del(headers[i])
		} else {
			req.Header.Set(headers[i], headers[i+1])
		}
	}
	return fetch(e.t, e.client, req)
}

// envelope builds a structurally valid (random) client envelope.
func envelope(password bool, size int) string {
	b := make([]byte, size)
	rand.Read(b)
	b[0], b[1] = 1, 0
	if password {
		b[1] = 1
	}
	return b64u.EncodeToString(b)
}

func createText(e *env, oneTime bool) createSecretResp {
	e.t.Helper()
	r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "oneTime": oneTime})
	if r.status != 201 {
		e.t.Fatalf("create: %d %s", r.status, r.body)
	}
	var out createSecretResp
	r.json(&out)
	return out
}

func TestOneTimeTextSecret(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	c := createText(e, true)
	if c.ReceiptToken == nil || c.UploadToken != nil || len(c.ID) != 22 {
		t.Fatalf("unexpected create response %+v", c)
	}
	if r := e.do("GET", "/api/secrets/"+c.ID, nil); r.status != 200 {
		t.Fatalf("status: %d", r.status)
	}
	r := e.do("POST", "/api/secrets/"+c.ID+"/open", nil)
	if r.status != 200 {
		t.Fatalf("open: %d %s", r.status, r.body)
	}
	var o openResp
	r.json(&o)
	if !o.OneTime || o.DownloadURL != nil || o.Ciphertext == "" {
		t.Fatalf("open resp %+v", o)
	}
	if r := e.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 404 {
		t.Fatalf("second open should 404, got %d", r.status)
	}
	if r := e.do("GET", "/api/secrets/"+c.ID, nil); r.status != 404 {
		t.Fatalf("status after burn should 404, got %d", r.status)
	}
	var rc receiptResp
	e.do("GET", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken).json(&rc)
	if rc.Status != statusBurned || rc.Views != 1 || rc.FirstViewedAt == nil {
		t.Fatalf("receipt %+v", rc)
	}
	for _, typ := range []events.Type{events.SecretCreated, events.SecretViewed, events.SecretDeleted, events.ReceiptViewed} {
		if !e.audit.has(typ) {
			t.Errorf("audit missing %s", typ)
		}
	}
	// Audit must never contain ciphertext.
	if strings.Contains(e.audit.b.String(), o.Ciphertext) {
		t.Fatal("audit log leaked ciphertext")
	}
}

func TestConcurrentOpenBurnsOnce(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	c := createText(e, true)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := e.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status == 200 {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d successful opens", ok)
	}
}

func TestMultiViewAndRevoke(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	c := createText(e, false)
	for range 2 {
		if r := e.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 200 {
			t.Fatal(r.status)
		}
	}
	var rc receiptResp
	e.do("GET", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken).json(&rc)
	if rc.Status != statusViewed || rc.Views != 2 {
		t.Fatalf("receipt %+v", rc)
	}
	if r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", "wrong"); r.status != 404 {
		t.Fatalf("wrong token: %d", r.status)
	}
	if r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken); r.status != 204 {
		t.Fatalf("revoke: %d %s", r.status, r.body)
	}
	if r := e.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 404 {
		t.Fatalf("open after revoke: %d", r.status)
	}
	e.do("GET", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken).json(&rc)
	if rc.Status != statusRevoked {
		t.Fatalf("receipt after revoke %+v", rc)
	}
}

func TestValidation(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Limits.MaxSecretBytes = 1000 })
	cases := []struct {
		name string
		body map[string]any
		code int
	}{
		{"bad expiry", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 10}, 400},
		{"too long expiry", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 31 * 86400}, 400},
		{"custom expiry ok", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 7200}, 201},
		{"not base64", map[string]any{"ciphertext": "***", "expiresIn": 3600}, 400},
		{"too short", map[string]any{"ciphertext": envelope(false, 20), "expiresIn": 3600}, 400},
		{"password flag mismatch", map[string]any{"ciphertext": envelope(true, 64), "expiresIn": 3600, "passwordProtected": false}, 400},
		{"password ok", map[string]any{"ciphertext": envelope(true, 64), "expiresIn": 3600, "passwordProtected": true}, 201},
		{"too large", map[string]any{"ciphertext": envelope(false, 1001), "expiresIn": 3600}, 413},
		{"unknown field", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "x": 1}, 400},
		{"fileSize without file", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "fileSize": 10}, 400},
		{"file too large", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "hasFile": true, "fileSize": 1 << 40}, 413},
	}
	for _, tc := range cases {
		if r := e.do("POST", "/api/secrets", tc.body); r.status != tc.code {
			t.Errorf("%s: got %d want %d (%s)", tc.name, r.status, tc.code, r.body)
		}
	}
	// CSRF header required.
	if r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600}, "X-Hush-Client", ""); r.status != 403 {
		t.Errorf("csrf: %d", r.status)
	}
	if r := e.do("GET", "/api/nope", nil); r.status != 404 {
		t.Errorf("unknown api: %d", r.status)
	}
}

func uploadFlow(t *testing.T, e *env, oneTime bool, payload []byte) createSecretResp {
	t.Helper()
	r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "oneTime": oneTime,
		"hasFile": true, "fileSize": len(payload)})
	if r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	var c createSecretResp
	r.json(&c)
	if c.UploadToken == nil {
		t.Fatal("no upload token")
	}
	// Not ready before upload.
	if r := e.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 409 {
		t.Fatalf("open before upload: %d", r.status)
	}
	if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", "bad"); r.status != 404 {
		t.Fatalf("bad upload token: %d", r.status)
	}
	if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload[:len(payload)-1], "X-Upload-Token", *c.UploadToken); r.status != 400 {
		t.Fatalf("short upload: %d", r.status)
	}
	if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken); r.status != 204 {
		t.Fatalf("upload: %d %s", r.status, r.body)
	}
	// A retry after a lost 204 learns the file is already there (review6 H2:
	// clients treat already_uploaded as success).
	if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken); r.status != 409 || !strings.Contains(string(r.body), `"already_uploaded"`) {
		t.Fatalf("re-upload must be refused as already_uploaded: %d %s", r.status, r.body)
	}
	return c
}

func TestOneTimeFile(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := make([]byte, 3<<20+7)
	rand.Read(payload)
	c := uploadFlow(t, e, true, payload)

	r := e.do("POST", "/api/secrets/"+c.ID+"/open", nil)
	var o openResp
	r.json(&o)
	if o.DownloadURL == nil || strings.Contains(*o.DownloadURL, "?") || o.DownloadToken == nil || o.FileSize != int64(len(payload)) {
		t.Fatalf("open: %+v", o)
	}
	tok := *o.DownloadToken
	if r := e.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 404 {
		t.Fatalf("claimed file secret re-open: %d", r.status)
	}
	if r := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", "wrong"); r.status != 404 {
		t.Fatalf("wrong claim token: %d", r.status)
	}
	if r := e.do("GET", *o.DownloadURL+"?token="+tok, nil); r.status != 404 {
		t.Fatalf("query-string token must not work: %d", r.status)
	}
	if r := e.do("HEAD", *o.DownloadURL, nil, "X-Download-Token", tok); r.status != 200 {
		t.Fatalf("HEAD: %d", r.status)
	}
	d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", tok)
	if d.status != 200 || !bytes.Equal(d.body, payload) {
		t.Fatalf("download: %d len=%d", d.status, len(d.body))
	}
	if r := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", tok); r.status != 404 {
		t.Fatalf("second download: %d", r.status)
	}
	if _, _, err := e.blobs.Get(context.Background(), c.ID); err == nil {
		t.Fatal("blob not deleted after one-time download")
	}
	var rc receiptResp
	e.do("GET", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken).json(&rc)
	if rc.Status != statusBurned || !rc.HasFile {
		t.Fatalf("receipt %+v", rc)
	}
}

func TestMultiViewFile(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := []byte("0123456789abcdef-encrypted-bytes")
	c := uploadFlow(t, e, false, payload)
	if d := e.do("GET", "/api/secrets/"+c.ID+"/file", nil); d.status != 404 {
		t.Fatalf("tokenless download: %d", d.status)
	}
	for range 2 {
		var o openResp
		e.do("POST", "/api/secrets/"+c.ID+"/open", nil).json(&o)
		if d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", *o.DownloadToken); !bytes.Equal(d.body, payload) {
			t.Fatalf("download %d", d.status)
		}
	}
	var rc receiptResp
	e.do("GET", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken).json(&rc)
	if rc.Views != 2 {
		t.Fatalf("views = %d", rc.Views)
	}
}

func TestSweeperExpires(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	e := newEnv(t, nil)
	payload := []byte("0123456789abcdef-encrypted-bytes")
	c := uploadFlow(t, e, true, payload)
	future := time.Now().Add(2 * time.Hour)
	store.Now = func() time.Time { return future }
	t.Cleanup(func() { store.Now = time.Now })
	e.srv.SweepOnce(context.Background())
	if _, _, err := e.blobs.Get(context.Background(), c.ID); err == nil {
		t.Fatal("blob survived expiry")
	}
	var rc receiptResp
	e.do("GET", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken).json(&rc)
	if rc.Status != statusExpired {
		t.Fatalf("receipt %+v", rc)
	}
	found := false
	for _, ev := range e.audit.events() {
		if ev.Type == events.SecretDeleted && ev.Details["reason"] == events.ReasonExpired && ev.SecretFingerprint == events.Fingerprint(c.ID) {
			found = true
		}
	}
	if !found {
		t.Fatal("no expiry event")
	}
}

// requestKey returns a fresh hybrid P-256 + ML-KEM-768 request public key
// (DESIGN §1.4), b64u.
func requestKey() string {
	return b64u.EncodeToString(rawRequestKey())
}

func rawRequestKey() []byte {
	k, err := hushcrypto.GenerateRequestKey(nil)
	if err != nil {
		panic(err)
	}
	return k.PublicKey()
}

// replyKeyMaterial returns valid reply key material (0x02 || ephemeral P-256
// || ML-KEM-768 ciphertext), b64u.
func replyKeyMaterial() string {
	return b64u.EncodeToString(rawReplyKeyMaterial())
}

func rawReplyKeyMaterial() []byte {
	_, m, err := hushcrypto.CreateResponseKey(nil, "test", rawRequestKey())
	if err != nil {
		panic(err)
	}
	return m
}

func TestSecretRequests(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	if r := e.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": "plaintext label", "expiresIn": 86400, "responseExpiresIn": 3600}); r.status != 400 {
		t.Fatalf("plaintext label accepted: %d", r.status)
	}
	label := envelope(false, 40)
	r := e.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": label, "expiresIn": 86400, "responseExpiresIn": 3600})
	if r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	var cr struct{ ID, ManageToken string }
	r.json(&cr)

	var pub map[string]any
	e.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...).json(&pub)
	if pub["label"] != label || pub["status"] != "open" || pub["requestedBy"] != nil {
		t.Fatalf("public view %+v", pub)
	}
	var st map[string]any
	e.do("GET", "/api/requests/"+cr.ID+"/response", nil, "X-Request-Token", cr.ManageToken).json(&st)
	if st["status"] != "open" || st["secretId"] != nil {
		t.Fatalf("pending response %+v", st)
	}

	eph := replyKeyMaterial()
	r = e.do("POST", "/api/requests/"+cr.ID+"/response", map[string]any{"ciphertext": envelope(false, 80), "ephemeralPublicKey": eph, "keyVersion": 1}, replyAuth()...)
	if r.status != 201 {
		t.Fatalf("respond: %d %s", r.status, r.body)
	}
	if r := e.do("POST", "/api/requests/"+cr.ID+"/response", map[string]any{"ciphertext": envelope(false, 80), "ephemeralPublicKey": eph, "keyVersion": 1}, replyAuth()...); r.status != 409 {
		t.Fatalf("second response: %d", r.status)
	}
	if r := e.do("GET", "/api/requests/"+cr.ID+"/response", nil, "X-Request-Token", "nope"); r.status != 404 {
		t.Fatalf("bad manage token: %d", r.status)
	}
	e.do("GET", "/api/requests/"+cr.ID+"/response", nil, "X-Request-Token", cr.ManageToken).json(&st)
	if st["status"] != "fulfilled" || st["ephemeralPublicKey"] != eph {
		t.Fatalf("fulfilled %+v", st)
	}
	sid, ok := st["secretId"].(string)
	if !ok {
		t.Fatalf("secretId %v", st["secretId"])
	}
	if r := e.do("POST", "/api/secrets/"+sid+"/open", nil); r.status != 200 {
		t.Fatalf("open response secret: %d", r.status)
	}
	if r := e.do("POST", "/api/secrets/"+sid+"/open", nil); r.status != 404 {
		t.Fatalf("response must be one-time: %d", r.status)
	}
	if !e.audit.has(events.RequestFulfilled) {
		t.Fatal("no request.fulfilled event")
	}

	// Cancel a fresh request; responses are then rejected.
	var cr2 struct{ ID, ManageToken string }
	e.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600}).json(&cr2)
	if r := e.do("DELETE", "/api/requests/"+cr2.ID, nil, "X-Request-Token", cr2.ManageToken); r.status != 204 {
		t.Fatalf("cancel: %d", r.status)
	}
	if r := e.do("POST", "/api/requests/"+cr2.ID+"/response", map[string]any{"ciphertext": envelope(false, 80), "ephemeralPublicKey": eph, "keyVersion": 1}, replyAuth()...); r.status != 409 {
		t.Fatalf("respond to cancelled: %d", r.status)
	}
	if r := e.do("POST", "/api/requests", map[string]any{"publicKey": "AAAA", "expiresIn": 86400, "responseExpiresIn": 3600}); r.status != 400 {
		t.Fatalf("bad public key: %d", r.status)
	}
}

func TestReadOnly(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.ReadOnly = true })
	if r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600}); r.status != 403 || !strings.Contains(string(r.body), "read_only") {
		t.Fatalf("read-only create: %d %s", r.status, r.body)
	}
	var cfg map[string]any
	e.do("GET", "/api/config", nil).json(&cfg)
	if subMap(t, cfg, "features")["readOnly"] != true {
		t.Fatalf("config %+v", cfg)
	}
}

func TestRateLimit(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.RateLimit.Enabled, c.RateLimit.PerMinute, c.RateLimit.Burst = true, 1, 2 })
	codes := []int{}
	for range 3 {
		codes = append(codes, e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600}).status)
	}
	if codes[0] != 201 || codes[1] != 201 || codes[2] != 429 {
		t.Fatalf("codes %v", codes)
	}
}

func TestStaticAndHeaders(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Theme.AppName = `Acme <Secrets>` })
	r := e.do("GET", "/s/abc", nil)
	if r.status != 200 || !strings.Contains(string(r.body), "<title>Acme &lt;Secrets&gt;</title>") {
		t.Fatalf("spa: %d %s", r.status, r.body)
	}
	for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "Referrer-Policy"} {
		if r.header.Get(h) == "" {
			t.Errorf("missing header %s", h)
		}
	}
	if r := e.do("GET", "/assets/app-1.js", nil); r.status != 200 || !strings.Contains(r.header.Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %v", r.status, r.header)
	}
	if r := e.do("GET", "/assets/missing.js", nil); r.status != 404 {
		t.Fatalf("missing asset: %d", r.status)
	}
	var cfg map[string]any
	e.do("GET", "/api/config", nil).json(&cfg)
	if cfg["appName"] != "Acme <Secrets>" || cfg["user"] != nil {
		t.Fatalf("config %+v", cfg)
	}
}

// ---- OIDC (mock provider) ----

func login(t *testing.T, e *env, email string) int {
	t.Helper()
	// Follow redirects until the mock authorize form.
	authURL := fetch(t, e.client, newRequest(t, "GET", e.ts.URL+"/auth/login?next=/dashboard", nil)).url // landed on /mock-oidc/authorize
	if !strings.HasSuffix(authURL.Path, "/mock-oidc/authorize") {
		t.Fatalf("expected mock authorize, got %s", authURL)
	}
	q := authURL.Query()
	form := url.Values{"email": {email}, "name": {"Tester"}, "verified": {"1"},
		"redirect_uri": {q.Get("redirect_uri")}, "state": {q.Get("state")}, "nonce": {q.Get("nonce")}, "code_challenge": {q.Get("code_challenge")}}
	req := newRequest(t, "POST", authURL.String(), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return fetch(t, e.client, req).status
}

func TestOIDCLoginAndDashboard(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.Addr, c.Auth.Enabled, c.Auth.Mock = "127.0.0.1:0", true, true
		c.Auth.AllowedDomains = []string{"example.com"}
		c.Auth.AllowedEmails = []string{"contractor@partner.org"}
	})
	if r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600}); r.status != 401 {
		t.Fatalf("anonymous create: %d", r.status)
	}
	if code := login(t, e, "mallory@evil.com"); code != 403 {
		t.Fatalf("disallowed domain login: %d", code)
	}
	if !e.audit.has(events.AuthLoginDenied) {
		t.Fatal("no login_denied event")
	}
	if code := login(t, e, "Alice@Example.com"); code != 200 {
		t.Fatalf("login: %d", code)
	}
	var me struct{ User *struct{ Email string } }
	e.do("GET", "/api/me", nil).json(&me)
	if me.User == nil || me.User.Email != "alice@example.com" {
		t.Fatalf("me: %+v", me)
	}
	c := createText(e, true)
	var list struct{ Items []receiptResp }
	e.do("GET", "/api/me/secrets", nil).json(&list)
	if len(list.Items) != 1 || list.Items[0].SecretID != c.ID {
		t.Fatalf("dashboard: %+v", list)
	}
	if r := e.do("DELETE", "/api/me/secrets/"+c.ID, nil); r.status != 204 {
		t.Fatalf("dashboard revoke: %d %s", r.status, r.body)
	}
	var cr struct{ ID string }
	e.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": "", "expiresIn": 86400, "responseExpiresIn": 3600}).json(&cr)
	var rl struct{ Items []map[string]any }
	e.do("GET", "/api/me/requests", nil).json(&rl)
	if len(rl.Items) != 1 || rl.Items[0]["id"] != cr.ID {
		t.Fatalf("requests: %+v", rl)
	}
	var pub map[string]any
	e.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...).json(&pub)
	if pub["requestedBy"] != "alice@example.com" {
		t.Fatalf("requestedBy: %+v", pub)
	}
	if !e.audit.has(events.AuthLogin) {
		t.Fatal("no auth.login event")
	}
	ev := e.audit.events()
	var created events.Event
	for _, x := range ev {
		if x.Type == events.SecretCreated {
			created = x
		}
	}
	if created.Actor != "alice@example.com" {
		t.Fatalf("audit actor %q", created.Actor)
	}

	// Logout without CSRF header/origin is refused; with header it works.
	if r := e.do("POST", "/auth/logout", nil, "X-Hush-Client", ""); r.status != 403 {
		t.Fatalf("csrf logout: %d", r.status)
	}
	e.do("POST", "/auth/logout", nil)
	e.do("GET", "/api/me", nil).json(&me)
	if me.User != nil {
		t.Fatal("still logged in after logout")
	}

	// An allow-listed individual email outside the domain works.
	if code := login(t, e, "contractor@partner.org"); code != 200 {
		t.Fatalf("allow-listed email login: %d", code)
	}
}

func TestSafeNext(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{"/dashboard": "/dashboard", "//evil.com": "/", "https://evil.com": "/", "/\\evil": "/", "": "/"} {
		if got := safeNextForTest(in); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
}

func sessionCookie(e *env) *http.Cookie {
	u, _ := url.Parse(e.ts.URL)
	for _, c := range e.client.Jar.Cookies(u) {
		if strings.HasSuffix(c.Name, "hush_session") {
			return c
		}
	}
	return nil
}

func meWithCookie(t *testing.T, e *env, c *http.Cookie, hdr ...string) *string {
	t.Helper()
	req := newRequest(t, "GET", e.ts.URL+"/api/me", nil)
	req.AddCookie(c)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	var me struct{ User *struct{ Email string } }
	fetch(t, testClient, req).json(&me)
	if me.User == nil {
		return nil
	}
	return &me.User.Email
}

func mockEnv(t *testing.T) *env {
	return newEnv(t, func(c *config.Config) {
		c.Addr, c.Auth.Enabled, c.Auth.Mock = "127.0.0.1:0", true, true
		c.Auth.AllowedDomains = []string{"example.com"}
	})
}

func TestLogoutRevokesSessionServerSide(t *testing.T) {
	t.Parallel()

	e := mockEnv(t)
	if code := login(t, e, "bob@example.com"); code != 200 {
		t.Fatalf("login %d", code)
	}
	stolen := sessionCookie(e)
	if stolen == nil || meWithCookie(t, e, stolen) == nil {
		t.Fatal("no working session cookie")
	}
	e.do("POST", "/auth/logout", nil)
	if meWithCookie(t, e, stolen) != nil {
		t.Fatal("copied cookie still works after logout")
	}

	// Re-login revokes the previous session too.
	login(t, e, "bob@example.com")
	first := sessionCookie(e)
	login(t, e, "bob@example.com")
	if meWithCookie(t, e, first) != nil {
		t.Fatal("previous session survived re-login")
	}
	if meWithCookie(t, e, sessionCookie(e)) == nil {
		t.Fatal("new session does not work")
	}
}

func TestSessionIgnoredOnForeignOrigin(t *testing.T) {
	t.Parallel()

	e := mockEnv(t)
	login(t, e, "bob@example.com")
	c := sessionCookie(e)
	if meWithCookie(t, e, c, "Sec-Fetch-Site", "same-origin") == nil {
		t.Fatal("same-origin request lost the session")
	}
	if meWithCookie(t, e, c, "Sec-Fetch-Site", "cross-site") != nil {
		t.Fatal("cross-site request saw the session")
	}
	if meWithCookie(t, e, c, "Origin", "https://evil.test") != nil {
		t.Fatal("foreign Origin saw the session")
	}
}

func TestOwnershipFollowsSubjectNotEmail(t *testing.T) {
	t.Parallel()

	e := mockEnv(t)
	login(t, e, "carol@example.com")
	c := createText(e, false)
	// Same email, different subject (the mock derives sub from the email, so
	// simulate by rewriting the stored owner): another subject must not see it.
	rec, _ := e.st.Get(context.Background(), store.KindSecret, c.ID)
	sr, _ := decodeRec[secretRec](rec)
	if sr.OwnerID == "" || strings.Contains(string(rec.Data), "carol") {
		t.Fatalf("owner not recorded, or address stored: %s", rec.Data)
	}
	rrec, _ := e.st.Get(context.Background(), store.KindReceipt, sr.ReceiptID)
	rr, _ := decodeRec[receiptRec](rrec)
	if by := e.srv.openCreator(string(store.KindReceipt), sr.ReceiptID, rr.CreatedBy); by != "carol@example.com" || strings.Contains(string(rrec.Data), "carol") {
		t.Fatalf("receipt creator %q / %s", by, rrec.Data)
	}
	sr.OwnerID = "someone-else"
	rec.Data = encodeRec(sr)
	if _, err := e.st.Update(context.Background(), store.KindSecret, c.ID, func(store.Record) (*store.Record, error) { return &rec, nil }); err != nil {
		t.Fatal(err)
	}
	if r := e.do("DELETE", "/api/me/secrets/"+c.ID, nil); r.status != 404 {
		t.Fatalf("revoke by email match: %d", r.status)
	}
}

func TestUnicodeLookalikeDomainRejected(t *testing.T) {
	t.Parallel()

	e := mockEnv(t)
	for _, email := range []string{"u@exampſe.com", "u@EXAMPLE.COMK", "u@example.comſ"} {
		if code := login(t, e, email); code != 403 {
			t.Fatalf("%q: login %d", email, code)
		}
	}
	if code := login(t, e, "U@EXAMPLE.COM"); code != 200 {
		t.Fatalf("ascii case-insensitive login failed: %d", code)
	}
}

func TestMockRejectsForeignRedirect(t *testing.T) {
	t.Parallel()

	e := mockEnv(t)
	form := url.Values{"email": {"a@example.com"}, "redirect_uri": {"https://evil.test/auth/callback"}, "state": {"s"}}
	req := newRequest(t, "POST", e.ts.URL+"/mock-oidc/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if r := fetch(t, testClient, req); r.status != 400 {
		t.Fatalf("foreign redirect_uri: %d", r.status)
	}
}

func TestTrustedProxies(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.TrustedProxies = []string{"10.0.0.0/8"} })
	r := func(remote, xff string) string {
		req := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
		req.RemoteAddr = remote + ":1234"
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		return e.srv.clientIP(req)
	}
	cases := []struct{ remote, xff, want string }{
		{"203.0.113.9", "1.2.3.4", "203.0.113.9"},    // untrusted peer: XFF ignored
		{"10.0.0.1", "1.2.3.4", "1.2.3.4"},           // trusted proxy
		{"10.0.0.1", "6.6.6.6, 1.2.3.4", "1.2.3.4"},  // spoofed left entry ignored
		{"10.0.0.1", "1.2.3.4, 10.0.0.2", "1.2.3.4"}, // chain of trusted proxies
		{"10.0.0.1", "garbage", "10.0.0.1"},          // malformed
		{"127.0.0.1", "1.2.3.4", "127.0.0.1"},        // loopback not trusted unless listed
	}
	for _, c := range cases {
		if got := r(c.remote, c.xff); got != c.want {
			t.Errorf("%s / %q -> %s want %s", c.remote, c.xff, got, c.want)
		}
	}
	if limitKey("2001:db8:1:2:aaaa::1") != limitKey("2001:db8:1:2:bbbb::9") || limitKey("2001:db8:1:3::1") == limitKey("2001:db8:1:2::1") {
		t.Fatal("IPv6 /64 bucketing")
	}
	if _, err := New(Options{Config: func() config.Config { c := config.Default(); c.TrustedProxies = []string{"nope"}; return c }(), Store: store.NewMemory()}); err == nil {
		t.Fatal("invalid CIDR accepted")
	}
}

func TestRateLimitCountsRejectedRequests(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.RateLimit.Enabled, c.RateLimit.PerMinute, c.RateLimit.Burst = true, 1, 2 })
	var codes []int
	for range 4 {
		codes = append(codes, e.do("POST", "/api/secrets", map[string]any{}, "X-Hush-Client", "").status)
	}
	if codes[0] != 403 || codes[3] != 429 {
		t.Fatalf("codes %v", codes)
	}
	denied := 0
	for _, ev := range e.audit.events() {
		if ev.Type == events.AccessDenied {
			denied++
		}
	}
	if denied != 2 {
		t.Fatalf("audit lines for denied requests = %d, want 2 (rest rate-limited)", denied)
	}
}

func TestReadOnlyBlocksUpload(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.ReadOnly = true })
	if r := e.do("PUT", "/api/secrets/AAAAAAAAAAAAAAAAAAAAAA/file", []byte("x"), "X-Upload-Token", "t"); r.status != 403 {
		t.Fatalf("read-only upload: %d", r.status)
	}
}

func TestSlowBodyIsCutOff(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.HTTP.APIReadTimeout = config.Duration(300 * time.Millisecond) })
	conn := dialRaw(t, e)
	writeRaw(t, conn, "POST /api/secrets HTTP/1.1\r\nHost: x\r\nX-Hush-Client: 1\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n{")
	start := time.Now()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	for {
		if _, err := conn.Read(buf); err != nil {
			break
		}
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("slow body held the connection for %v", d)
	}
}

func TestOrphanBlobSweep(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	keep := uploadFlow(t, e, false, []byte("0123456789abcdef-encrypted-bytes"))
	orphan := "orphanorphanorphan12"
	// A leftover whose record expired (its stored expiry has passed).
	if err := e.blobs.Put(context.Background(), orphan, bytes.NewReader([]byte("abc")), 3, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	e.srv.SweepOrphanBlobs(context.Background(), -time.Minute) // everything counts as old
	if _, _, err := e.blobs.Get(context.Background(), orphan); err == nil {
		t.Fatal("orphan survived")
	}
	if _, _, err := e.blobs.Get(context.Background(), keep.ID); err != nil {
		t.Fatal("live blob deleted:", err)
	}
}
