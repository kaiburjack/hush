package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/store"
)

// Regression tests for the review4 input-validation findings (V1-V13) and
// the secret-request parity gaps (Q1-Q5).

func jsonSecretBody(extra string) []byte {
	return []byte(`{"ciphertext":"` + envelope(false, 64) + `","expiresIn":3600` + extra + `}`)
}

// V4: strict JSON bodies.
func TestStrictJSONBodies(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cases := map[string]struct {
		body []byte
		ct   string
		want int
	}{
		"ok":                       {jsonSecretBody(`,"oneTime":true`), "application/json", 201},
		"ok charset":               {jsonSecretBody(""), "application/json; charset=utf-8", 201},
		"trailing garbage":         {append(jsonSecretBody(""), []byte(`GARBAGE{"x":[1,2`)...), "application/json", 400},
		"second value":             {append(jsonSecretBody(""), []byte(`{}`)...), "application/json", 400},
		"duplicate key":            {jsonSecretBody(`,"oneTime":true,"oneTime":false`), "application/json", 400},
		"case-variant duplicate":   {jsonSecretBody(`,"oneTime":true,"ONETIME":false`), "application/json", 400},
		"case-variant field alone": {jsonSecretBody(`,"OneTime":true`), "application/json", 400},
		"jsonp content type":       {jsonSecretBody(""), "application/jsonp-whatever", 415},
		"json suffix type":         {jsonSecretBody(""), "application/json-patch+json", 415},
		"other charset":            {jsonSecretBody(""), "application/json; charset=latin1", 415},
		"trailing whitespace ok":   {append(jsonSecretBody(""), []byte(" \n")...), "application/json", 201},
	}
	for name, c := range cases {
		if r := e.raw("POST", "/api/secrets", c.body, c.ct); r.status != c.want {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if err := strictScan([]byte(`{"a":{"b":1,"B":2}}`), nil); err == nil {
		t.Error("nested case-variant duplicate accepted")
	}
	if err := strictScan([]byte(`{"a":[{"b":1},{"b":2}],"c":1}`), nil); err != nil {
		t.Errorf("same key in sibling objects refused: %v", err)
	}
}

// V5: the server uses the strict base64url rule.
func TestServerBase64IsStrict(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	ct := envelope(false, 64)
	for name, v := range map[string]string{
		"CR/LF":   ct[:10] + "\r\n" + ct[10:],
		"padding": ct + "==",
		"space":   " " + ct,
	} {
		if r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": v, "expiresIn": 3600}); r.status != 400 {
			t.Errorf("%s: %d", name, r.status)
		}
	}
}

// V3: a note at max_note_length fits the body limit (max 10000 code points).
func TestNoteAtCapFitsBodyLimit(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Requests.MaxNoteLength = 10000 })
	label := envelope(false, noteEnvelopeCap(100))
	note := envelope(false, noteEnvelopeCap(10000))
	r := e.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": label, "note": note,
		"expiresIn": 3600, "responseExpiresIn": 3600})
	if r.status != 201 {
		t.Fatalf("note at the cap: %d %s", r.status, r.body)
	}
	r = e.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "note": envelope(false, noteEnvelopeCap(10000)+1),
		"expiresIn": 3600, "responseExpiresIn": 3600})
	if r.status != 400 {
		t.Fatalf("note over the cap: %d", r.status)
	}
}

// Q4/Q5: labels are capped like notes (requests.max_label_length), and an
// empty-plaintext label envelope is accepted.
func TestLabelCapAndEmptyLabel(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	var cfg configResp
	e.do("GET", "/api/config", nil).json(&cfg)
	if cfg.Features["maxLabelLength"] != float64(100) {
		t.Fatalf("maxLabelLength = %v", cfg.Features["maxLabelLength"])
	}
	for size, want := range map[int]int{30: 201, noteEnvelopeCap(100): 201, noteEnvelopeCap(100) + 1: 400, 4096: 400} {
		r := e.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": envelope(false, size),
			"expiresIn": 3600, "responseExpiresIn": 3600})
		if r.status != want {
			t.Errorf("label envelope %d bytes: %d", size, r.status)
		}
	}
}

// V6: malformed path IDs are 404 before any handler work.
func TestPathIDsValidated(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	long := strings.Repeat("A", 100000)
	for _, p := range []string{"/api/secrets/" + long, "/api/secrets/short", "/api/secrets/a%2Fb%00cdefgh/open",
		"/api/requests/" + strings.Repeat("x", 65), "/api/secrets/abc.defghij/file"} {
		m := "GET"
		if strings.HasSuffix(p, "/open") {
			m = "POST"
		}
		if r := e.do(m, p, nil); r.status != 404 {
			t.Errorf("%s %s: %d", m, p[:min(len(p), 40)], r.status)
		}
	}
}

// V6: requestCode checks the ID before starting background work.
func TestRequestCodeValidatesIDFirst(t *testing.T) {
	t.Parallel()

	e, sink := parityEnv(t, nil)
	r := e.fresh(t).do("POST", "/api/secrets/bad.id!/code", map[string]any{"email": "bob@partner.test"})
	if r.status != 404 {
		t.Fatalf("bad id: %d", r.status)
	}
	e.srv.Close() // waits for any background work
	if n := len(sink.Messages()); n != 0 {
		t.Fatalf("%d mails for a malformed id", n)
	}
}

// V7: a corrupt receipt record is a clean error, never a panic.
func TestCorruptReceiptOnRevoke(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	c := mustCreate(t, alice, nil)
	sr, _, err := e.srv.loadSecret(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Update(context.Background(), store.KindReceipt, sr.ReceiptID, func(cur store.Record) (*store.Record, error) {
		cur.Data = []byte(`{"s":123}`)
		return &cur, nil
	}); err != nil {
		t.Fatal(err)
	}
	r := alice.do("DELETE", "/api/me/secrets/"+c.ID, nil)
	if r.status != 500 || !strings.Contains(string(r.body), `"internal"`) {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if strings.Contains(string(r.body), "panic") {
		t.Fatal("recovered panic")
	}
}

// V9: recipients follow the shared address rule (net/mail accepts them).
func TestRecipientRule(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{".a@x", "a.@x", "a..b@x", "a@x..y", "a@.x", "a@x.", "a@-x", "a@x_y", "a@x/y", "a@x?y",
		"a@x#y", "a@x%y", "a@x!y", "a@bücher.example", "a@b@c", "a b@x", "a@x\u202e"} {
		if _, ok := validRecipient(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"a@b", "a'b@x", "first.last+tag@sub.example.co", "a@xn--bcher-kva.example", "A@EXAMPLE.COM"} {
		if _, valid := validRecipient(ok); !valid {
			t.Errorf("%q refused", ok)
		}
	}
}

// V11: X-Forwarded-For hops with ports or brackets.
func TestXFFPortsAndBrackets(t *testing.T) {
	t.Parallel()

	s := &Server{}
	s.trusted, _ = parseCIDRs([]string{"10.0.0.1"})
	for xff, want := range map[string]string{
		"203.0.113.7:51234":   "203.0.113.7",
		"[2001:db8::1]":       "2001:db8::1",
		"[2001:db8::1]:443":   "2001:db8::1",
		"2001:db8::2":         "2001:db8::2",
		" 198.51.100.4 ":      "198.51.100.4",
		"garbage, 10.0.0.1":   "10.0.0.1",
		"203.0.113.9, [::1]x": "10.0.0.1",
	} {
		r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
		r.RemoteAddr = "10.0.0.1:5555"
		r.Header.Set("X-Forwarded-For", xff)
		if got := s.clientIP(r); got != want {
			t.Errorf("%q -> %s, want %s", xff, got, want)
		}
	}
}

// V13: min_expiry also applies to presets.
func TestMinExpiryAppliesToPresets(t *testing.T) {
	t.Parallel()

	c := config.Default()
	c.Policy.MinExpiry = config.Duration(2 * time.Hour)
	if c.AllowedExpiry(time.Hour) {
		t.Fatal("1h preset allowed below min_expiry 2h")
	}
	if c.Validate() == nil {
		t.Fatal("config with a preset below min_expiry accepted")
	}
}

// V1: the server works with a canonical origin whatever the spelling of
// BaseURL, so HTTPS detection and origin checks agree.
func TestBaseURLCanonicalised(t *testing.T) {
	t.Parallel()

	srv := httpsServer(t, nil)
	if srv.baseURL != "https://secrets.example.com" {
		t.Fatalf("baseURL %q", srv.baseURL)
	}
	cfg := config.Default()
	cfg.Database.Driver, cfg.Files.Enabled = "memory", false
	s2, err := New(Options{Config: cfg, Store: store.NewMemory(), BaseURL: "HTTPS://Secrets.Example.com/"})
	if err != nil {
		t.Fatal(err)
	}
	if s2.baseURL != "https://secrets.example.com" {
		t.Fatalf("baseURL %q", s2.baseURL)
	}
	// HSTS (an https-prefix check) now applies to the canonical origin.
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/api/config", nil)
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	s2.ServeHTTP(w, r)
	if w.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("no HSTS for an upper-case HTTPS public URL")
	}
}

// V2: with auth.mock, /mock-oidc and /auth refuse proxied or foreign-host requests.
func TestMockRefusesProxiedRequests(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Auth.Enabled, c.Auth.Mock, c.Addr = true, true, "127.0.0.1:0" })
	cl := &http.Client{Transport: testTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(p string, hdr map[string]string, host string) int {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, e.ts.URL+p, nil)
		if host != "" {
			req.Host = host
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return res.StatusCode
	}
	paths := []string{"/mock-oidc/.well-known/openid-configuration", "/auth/login"}
	for _, p := range paths {
		if st := do(p, nil, ""); st == http.StatusForbidden {
			t.Errorf("direct %s refused", p)
		}
		for name, hdr := range map[string]map[string]string{
			"xff":       {"X-Forwarded-For": "203.0.113.9"},
			"xf-proto":  {"X-Forwarded-Proto": "https"},
			"xf-host":   {"X-Forwarded-Host": "secrets.example.com"},
			"forwarded": {"Forwarded": "for=203.0.113.9"},
			"real-ip":   {"X-Real-IP": "203.0.113.9"},
		} {
			if st := do(p, hdr, ""); st != http.StatusForbidden {
				t.Errorf("%s %s: %d", name, p, st)
			}
		}
		if st := do(p, nil, "secrets.example.com"); st != http.StatusForbidden {
			t.Errorf("foreign Host %s: %d", p, st)
		}
	}
	// The SPA and API are unaffected.
	if st := do("/api/config", map[string]string{"X-Forwarded-For": "203.0.113.9"}, ""); st != 200 {
		t.Errorf("api behind proxy: %d", st)
	}
}

// Info: a state-changing API request with Origin: null is refused.
func TestOriginNullRefused(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	if r := e.raw("POST", "/api/secrets", jsonSecretBody(""), "application/json", "Origin", "null"); r.status != 403 {
		t.Fatalf("Origin null: %d", r.status)
	}
}

// Q1: a reply must name the current key version; a replace in between is
// 412 key_changed and the request stays open.
func TestRequestKeyVersion(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e, "expiresIn", 3600, "responseExpiresIn", 3600)
	tok := []string{"X-Request-Token", cr.ManageToken}
	var pub map[string]any
	e.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...).json(&pub)
	if pub["keyVersion"] != float64(1) {
		t.Fatalf("keyVersion %v", pub["keyVersion"])
	}
	if r := e.do("POST", "/api/requests/"+cr.ID+"/response", map[string]any{"ciphertext": envelope(false, 64), "ephemeralPublicKey": replyKeyMaterial()}, replyAuth()...); r.status != 400 {
		t.Fatalf("missing keyVersion: %d", r.status)
	}
	// The responder fetched version 1; then the requester replaces the key.
	if r := e.do("PUT", "/api/requests/"+cr.ID+"/key", map[string]any{"publicKey": requestKey()}, tok...); r.status != 204 {
		t.Fatal(r.status)
	}
	r := respond(e, cr.ID, "keyVersion", 1)
	var er apiErr
	_ = json.Unmarshal(r.body, &er)
	if r.status != http.StatusPreconditionFailed || er.Code != "key_changed" {
		t.Fatalf("stale reply: %d %s", r.status, r.body)
	}
	var st map[string]any
	e.do("GET", "/api/requests/"+cr.ID+"/response", nil, tok...).json(&st)
	if st["status"] != "open" {
		t.Fatalf("request no longer open: %v", st)
	}
	if r := respond(e, cr.ID, "keyVersion", 2); r.status != 201 {
		t.Fatalf("current version: %d %s", r.status, r.body)
	}
}

// Q1 under -race: concurrent replace and reply never fulfil with a stale key.
func TestRequestKeyVersionConcurrent(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	for round := range 10 {
		cr := createRequest(t, e, "expiresIn", 3600, "responseExpiresIn", 3600)
		var wg sync.WaitGroup
		var replaced, replied int
		wg.Add(2)
		go func() {
			defer wg.Done()
			replaced = e.do("PUT", "/api/requests/"+cr.ID+"/key", map[string]any{"publicKey": requestKey()}, "X-Request-Token", cr.ManageToken).status
		}()
		go func() { defer wg.Done(); replied = respond(e, cr.ID, "keyVersion", 1).status }()
		wg.Wait()
		rec, err := e.st.Get(context.Background(), store.KindRequest, cr.ID)
		if err != nil {
			t.Fatal(err)
		}
		rq, _ := decodeRec[requestRec](rec)
		switch {
		case replied == 201 && replaced == 204:
			t.Fatalf("round %d: both a v1 reply and a key replace succeeded", round)
		case replied == 201 && (rq.Status != reqFulfilled || rq.keyVersion() != 1):
			t.Fatalf("round %d: fulfilled with key version %d", round, rq.keyVersion())
		case replied == 412 && (rq.Status != reqOpen || rq.keyVersion() != 2):
			t.Fatalf("round %d: 412 but status %s v%d", round, rq.Status, rq.keyVersion())
		case replied != 201 && replied != 412:
			t.Fatalf("round %d: reply %d", round, replied)
		}
	}
}

// Q3: fulfilment clears the stored label and note.
func TestFulfilmentClearsLabelAndNote(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e, "expiresIn", 3600, "responseExpiresIn", 3600, "label", envelope(false, 40), "note", envelope(false, 50))
	if r := respond(e, cr.ID); r.status != 201 {
		t.Fatal(r.status)
	}
	rec, _ := e.st.Get(context.Background(), store.KindRequest, cr.ID)
	rq, _ := decodeRec[requestRec](rec)
	if rq.Label != nil || rq.Note != nil {
		t.Fatalf("label/note kept after fulfilment: %d %d bytes", len(rq.Label), len(rq.Note))
	}
}

// Q2: only "not found" is a 404; any other store error is 503 with Retry-After.
func TestStoreErrorsAreNot404(t *testing.T) {
	t.Parallel()

	fs := &flakyStore{Store: store.NewMemory()}
	e := newEnvWith(t, fs, nil)
	c := createText(e, false)
	cr := createRequest(t, e, "expiresIn", 3600, "responseExpiresIn", 3600)
	fs.set(true, true)
	for _, rt := range []struct {
		m, p string
		hdr  []string
	}{
		{"GET", "/api/secrets/" + c.ID, nil},
		{"POST", "/api/secrets/" + c.ID + "/open", nil},
		{"GET", "/api/secrets/" + c.ID + "/file", nil},
		{"GET", "/api/requests/" + cr.ID, nil},
		{"GET", "/api/requests/" + cr.ID + "/response", []string{"X-Request-Token", cr.ManageToken}},
		{"DELETE", "/api/requests/" + cr.ID, []string{"X-Request-Token", cr.ManageToken}},
		{"GET", "/api/receipts", []string{"X-Receipt-Token", *c.ReceiptToken}},
	} {
		var body any
		if rt.m == "POST" {
			body = map[string]any{}
		}
		r := e.do(rt.m, rt.p, body, rt.hdr...)
		if r.status != 503 || r.header.Get("Retry-After") == "" {
			t.Errorf("%s %s with the store down: %d %s", rt.m, rt.p, r.status, r.body)
		}
	}
	if r := respond(e, cr.ID); r.status != 503 {
		t.Errorf("respond with the store down: %d", r.status)
	}
}

// V12: invalid file sizes are 400, not 413.
func TestInvalidFileSizeIs400(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	for _, n := range []int{-5, 0, 15} {
		r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "hasFile": true, "fileSize": n})
		if r.status != 400 {
			t.Errorf("fileSize %d: %d", n, r.status)
		}
	}
}
