package server

// Regression tests for the logging audit (review5).

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/logging"
	"github.com/HBTGmbH/hush/internal/metrics"
	"github.com/HBTGmbH/hush/internal/store"
	"github.com/HBTGmbH/hush/internal/webhook"
)

func captureSlog(t *testing.T, level slog.Level) *syncBuf {
	t.Helper()
	buf := &syncBuf{}
	old := slog.Default()
	slog.SetDefault(logging.New(buf, logging.FormatText, level))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

func (s *syncBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// Info: every response carries an X-Request-ID (a trusted proxy's valid one
// is kept, anything else replaced), and the access log line has it, with
// method, route, status, duration and bytes, but no IP unless audit.log_ip.
func TestRequestIDAndAccessLog(t *testing.T) {
	// Not parallel: captures the global slog default.
	logs := captureSlog(t, slog.LevelDebug)
	e := newEnv(t, func(c *config.Config) { c.Audit.LogIP = false })
	r := e.do("GET", "/api/config", nil, "X-Request-ID", "client-chosen-id")
	id := r.header.Get("X-Request-ID")
	if id == "" || id == "client-chosen-id" {
		t.Fatalf("untrusted client's request ID kept or none generated: %q", id)
	}
	line := ""
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "msg=http ") && strings.Contains(l, "request_id="+id) {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("no access log line with request_id=%s:\n%s", id, logs.String())
	}
	for _, f := range []string{"method=GET", `route="GET /api/config"`, "status=200", "dur=", "bytes="} {
		if !strings.Contains(line, f) {
			t.Errorf("access log lacks %s: %s", f, line)
		}
	}
	if strings.Contains(line, "ip=") || strings.Contains(line, "127.0.0.1") {
		t.Errorf("IP logged without audit.log_ip: %s", line)
	}
	if !strings.HasPrefix(strings.TrimPrefix(line, "time="), time.Now().UTC().Format("2006-01-02T")) || !strings.Contains(line, "Z level=") {
		t.Errorf("timestamp not UTC: %s", line)
	}

	// Behind a trusted proxy the proxy's ID is kept (if valid); the IP is
	// logged with audit.log_ip.
	logs2 := captureSlog(t, slog.LevelDebug)
	e2 := newEnv(t, func(c *config.Config) { c.TrustedProxies = []string{"127.0.0.1"}; c.Audit.LogIP = true })
	if r := e2.do("GET", "/api/config", nil, "X-Request-ID", "proxy-id-42"); r.header.Get("X-Request-ID") != "proxy-id-42" {
		t.Fatalf("trusted proxy's ID: %q", r.header.Get("X-Request-ID"))
	}
	if !strings.Contains(logs2.String(), "request_id=proxy-id-42") || !strings.Contains(logs2.String(), "ip=127.0.0.1") {
		t.Fatalf("access log: %s", logs2.String())
	}
	if r := e2.do("GET", "/api/config", nil, "X-Request-ID", "bad id\twith space"); r.header.Get("X-Request-ID") == "bad id\twith space" {
		t.Fatal("invalid request ID kept")
	}
}

// Info: error lines logged during a request carry its request_id.
func TestErrorLogsCarryRequestID(t *testing.T) {
	// Not parallel: captures the global slog default.
	logs := captureSlog(t, slog.LevelInfo)
	fs := &faultStore{Store: store.NewMemory()}
	e := newFaultEnv(t, fs, faultOpts{})
	c := createText(e, true)
	fs.set(func() { fs.failDel = func(store.Kind) bool { return true } })
	r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken)
	id := r.header.Get("X-Request-ID")
	if !strings.Contains(logs.String(), "store unavailable") || !strings.Contains(logs.String(), "request_id="+id) {
		t.Fatalf("error line without request_id=%s:\n%s", id, logs.String())
	}
}

// L8: a store outage logs one "store unavailable" line per interval (with
// a count of the suppressed ones), not one per request.
func TestStoreOutageLogIsSampled(t *testing.T) {
	// Not parallel: captures the global slog default.
	logs := captureSlog(t, slog.LevelInfo)
	fs := &faultStore{Store: store.NewMemory()}
	e := newFaultEnv(t, fs, faultOpts{})
	c := createText(e, false)
	fs.set(func() { fs.failDel = func(store.Kind) bool { return true } })
	for range 20 {
		if r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken); r.status != 503 {
			t.Fatalf("%d", r.status)
		}
	}
	if n := strings.Count(logs.String(), "store unavailable"); n != 1 {
		t.Fatalf("want 1 sampled line, got %d:\n%s", n, logs.String())
	}
}

// M1: CSP violation reports carry the page URL (document-uri); pages and
// API paths with a secret, request or inbox ID never ask for them.
func TestCSPReportingOnlyOnIDFreePages(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.HTTP.CSPReportURI = "https://csp.example.com/r" })
	for p, want := range map[string]bool{
		"/":                                        true,
		"/request":                                 true,
		"/dashboard":                               true,
		"/api/config":                              true,
		"/s/AAAAAAAAAAAAAAAAAAAAAA":                false,
		"/r/AAAAAAAAAAAAAAAAAAAAAA":                false,
		"/inbox/AAAAAAAAAAAAAAAAAAAAAA":            false,
		"/api/secrets/AAAAAAAAAAAAAAAAAAAAAA":      false,
		"/api/requests/AAAAAAAAAAAAAAAAAAAAAA":     false,
		"/api/me/secrets/AAAAAAAAAAAAAAAAAAAAAA":   false,
		"/some/unknown/AAAAAAAAAAAAAAAAAAAAAA/xyz": false,
	} {
		r := e.do("GET", p, nil)
		csp := r.header.Get("Content-Security-Policy")
		has := strings.Contains(csp, "report-uri") || strings.Contains(csp, "report-to")
		if has != want || (r.header.Get("Reporting-Endpoints") != "") != want {
			t.Errorf("%s: reporting=%v (CSP %q, Reporting-Endpoints %q), want %v", p, has, csp, r.header.Get("Reporting-Endpoints"), want)
		}
		if csp == "" {
			t.Errorf("%s: no CSP at all", p)
		}
	}
}

// Info: secret.deleted after a code-verified burn carries the same actor as
// secret.viewed.
func TestBurnAfterEmailCodeKeepsActor(t *testing.T) {
	t.Parallel()

	e, sink := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	c := mustCreate(t, alice, map[string]any{"recipient": "bob@partner.test"})
	bob := e.fresh(t)
	code := requestCode(t, bob, sink, c.ID, "bob@partner.test", 1)
	if r := verify(bob, c.ID, "bob@partner.test", code); r.status != 200 && r.status != 204 {
		t.Fatalf("verify: %d %s", r.status, r.body)
	}
	if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 200 {
		t.Fatalf("open: %d %s", r.status, r.body)
	}
	var viewed, deleted string
	for _, ev := range e.audit.events() {
		switch ev.Type {
		case events.SecretViewed:
			viewed = ev.Actor
		case events.SecretDeleted:
			deleted = ev.Actor
		default:
		}
	}
	if viewed == "" || viewed != deleted {
		t.Fatalf("viewed by %q, deleted by %q", viewed, deleted)
	}
}

// review5 probe TestZZLogProbe: drive the main flows with marker values and
// grep every operator output (slog at debug, audit, webhooks, /metrics) for
// raw IDs, tokens, keys, plaintext and webhook credentials.
func TestNoSecretsInOperatorOutputs(t *testing.T) {
	// Not parallel: captures the global slog default (checks no package logs secrets).
	logs := captureSlog(t, slog.LevelDebug)
	hooks := &syncBuf{}
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = hooks.Write(append(b, '\n'))
		w.WriteHeader(204)
	}))
	defer recv.Close()

	e, sink := parityEnv(t, nil)
	m := metrics.New()
	e.srv.bus.Subscribe(m)
	d := webhook.NewDispatcher([]config.Webhook{
		{URL: recv.URL + "/ok", Secret: "WHSECRETMARK0123456789"},
		// dead endpoint with a token in the path and the query
		{URL: "http://127.0.0.1:1/hook/HOOKPATHMARK?token=HOOKQMARK", Secret: "WHSECRETMARK0123456789"},
	})
	d.SetBackoff([]time.Duration{10 * time.Millisecond})
	e.srv.bus.Subscribe(d)

	var raw []string
	alice := e.signedIn(t, "alice@example.com")
	for _, c := range alice.client.Jar.Cookies(mustURL(t, e.ts.URL)) {
		raw = append(raw, c.Value)
	}
	c1 := mustCreate(t, alice, map[string]any{"recipient": "Bob@Partner.test"})
	raw = append(raw, c1.ID, deref(c1.ReceiptToken))
	payload := bytes.Repeat([]byte("FILEPLAINMARK"), 10)
	c2 := uploadFlow(t, alice, true, payload)
	raw = append(raw, c2.ID, deref(c2.UploadToken), deref(c2.ReceiptToken))
	r := alice.do("POST", "/api/secrets/"+c2.ID+"/open", nil)
	var o openResp
	r.json(&o)
	raw = append(raw, deref(o.DownloadToken), o.Ciphertext)
	alice.do("GET", "/api/secrets/"+c2.ID+"/file", nil, "X-Download-Token", deref(o.DownloadToken))
	alice.do("GET", "/api/receipts", nil, "X-Receipt-Token", deref(c1.ReceiptToken))

	bob := e.fresh(t)
	code := requestCode(t, bob, sink, c1.ID, "bob@partner.test", 1)
	raw = append(raw, code)
	verify(bob, c1.ID, "bob@partner.test", "000000")
	verify(bob, c1.ID, "bob@partner.test", code)
	bob.do("POST", "/api/secrets/"+c1.ID+"/open", nil)
	bob.do("POST", "/api/secrets/"+c1.ID+"/code", map[string]any{"email": "victim.person@somewhere.test"})

	c3 := mustCreate(t, e.fresh(t), nil, bearer()...)
	raw = append(raw, c3.ID, parityToken, parityKey)
	e.fresh(t).do("POST", "/api/secrets", secretBody(nil), "Authorization", "Bearer BADBEARERMARK0123456789")
	e.fresh(t).do("DELETE", "/api/receipts", nil, "X-Receipt-Token", "BADRECEIPTMARK")
	raw = append(raw, "BADBEARERMARK", "BADRECEIPTMARK")

	rr := alice.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 3600, "responseExpiresIn": 3600})
	var rq struct {
		ID          string `json:"id"`
		ManageToken string `json:"manageToken"`
	}
	rr.json(&rq)
	raw = append(raw, rq.ID, rq.ManageToken)
	bob.do("POST", "/api/requests/"+rq.ID+"/response", map[string]any{"ciphertext": envelope(false, 64), "ephemeralPublicKey": replyKeyMaterial(), "keyVersion": 1}, replyAuth()...)
	alice.do("GET", "/api/requests/"+rq.ID+"/response", nil, "X-Request-Token", rq.ManageToken)

	f := e.fresh(t)
	fetch(t, f.client, newRequest(t, "GET", e.ts.URL+"/auth/login", nil))
	f.do("GET", "/auth/callback?error=ERRMARK%0Alevel%3DERROR%20msg%3Dforged%1b%5B31m&error_description=DESCMARK%0D%0Ax%3Dy", nil)
	fetch(t, f.client, newRequest(t, "GET", e.ts.URL+"/auth/login", nil))
	f.do("GET", "/auth/callback?code=OIDCCODEMARK&state=OIDCSTATEMARK", nil)
	raw = append(raw, "OIDCCODEMARK", "OIDCSTATEMARK")

	req := newRequest(t, "POST", e.ts.URL+"/api/secrets/"+c3.ID+"/open", nil)
	req.Header.Set("Origin", "https://evil.test")
	fetch(t, f.client, req)

	time.Sleep(300 * time.Millisecond)
	d.Close()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))

	outs := map[string]string{"slog": logs.String(), "audit": e.audit.String(), "webhooks": hooks.String(), "metrics": rec.Body.String()}
	extra := []string{"HOOKPATHMARK", "HOOKQMARK", "WHSECRETMARK", "FILEPLAINMARK"}
	for name, out := range outs {
		for _, v := range append(append([]string{}, raw...), extra...) {
			if v != "" && strings.Contains(out, v) {
				t.Errorf("LEAK %s contains %.40q", name, v)
			}
		}
	}
	if !strings.Contains(logs.String(), "webhook delivery problems") {
		t.Errorf("the dead webhook was not reported:\n%s", logs.String())
	}
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
