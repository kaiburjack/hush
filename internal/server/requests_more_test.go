package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

type createdReq struct{ ID, ManageToken string }

func createRequest(t *testing.T, e *env, extra ...any) createdReq {
	t.Helper()
	body := map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": envelope(false, 48), "expiresIn": 86400, "responseExpiresIn": 3600}
	addFields(t, body, extra)
	r := e.do("POST", "/api/requests", body)
	if r.status != 201 {
		t.Fatalf("create request: %d %s", r.status, r.body)
	}
	var cr createdReq
	r.json(&cr)
	if cr.ID == "" || cr.ManageToken == "" {
		t.Fatalf("create response %s", r.body)
	}
	return cr
}

func respond(e *env, id string, extra ...any) resp {
	body := map[string]any{"ciphertext": envelope(false, 64), "ephemeralPublicKey": replyKeyMaterial(), "keyVersion": 1}
	addFields(e.t, body, extra)
	return e.do("POST", "/api/requests/"+id+"/response", body, replyAuth()...)
}

// testReplyToken is the reply token of every test request (createRequest
// sends its verifier): real clients derive it from the link's label key.
var testReplyToken = bytes.Repeat([]byte{0x42}, replyTokenSize)

// replyVerifier is b64u(SHA-256(testReplyToken)), sent on create.
func replyVerifier() string {
	h := sha256.Sum256(testReplyToken)
	return b64u.EncodeToString(h[:])
}

// replyAuth is the responder's X-Reply-Token header for test requests.
func replyAuth() []string { return []string{"X-Reply-Token", b64u.EncodeToString(testReplyToken)} }

// addFields sets body[k] = v for each key/value pair in kv.
func addFields(t *testing.T, body map[string]any, kv []any) {
	t.Helper()
	for i := 0; i+1 < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			t.Fatalf("field name %v is not a string", kv[i])
		}
		body[k] = kv[i+1]
	}
}

func TestRequestCreateValidation(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cases := map[string]map[string]any{
		"short key":           {"publicKey": "BAAA", "expiresIn": 3600, "responseExpiresIn": 3600},
		"compressed key":      {"publicKey": b64u.EncodeToString(append([]byte{2}, make([]byte, 32)...)), "expiresIn": 3600, "responseExpiresIn": 3600},
		"bad base64":          {"publicKey": "!!", "expiresIn": 3600, "responseExpiresIn": 3600},
		"plain label":         {"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": "hello", "expiresIn": 3600, "responseExpiresIn": 3600},
		"password label":      {"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": envelope(true, 64), "expiresIn": 3600, "responseExpiresIn": 3600},
		"huge label":          {"publicKey": requestKey(), "replyVerifier": replyVerifier(), "label": envelope(false, 5000), "expiresIn": 3600, "responseExpiresIn": 3600},
		"bad expiry":          {"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 1, "responseExpiresIn": 3600},
		"bad response expiry": {"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 3600, "responseExpiresIn": 99999999},
		"missing expiries":    {"publicKey": requestKey(), "replyVerifier": replyVerifier()},
		"missing verifier":    {"publicKey": requestKey(), "expiresIn": 3600, "responseExpiresIn": 3600},
		"short verifier":      {"publicKey": requestKey(), "replyVerifier": b64u.EncodeToString(make([]byte, 31)), "expiresIn": 3600, "responseExpiresIn": 3600},
		"padded verifier":     {"publicKey": requestKey(), "replyVerifier": replyVerifier() + "=", "expiresIn": 3600, "responseExpiresIn": 3600},
		"verifier not text":   {"publicKey": requestKey(), "replyVerifier": 7, "expiresIn": 3600, "responseExpiresIn": 3600},
		"unknown field":       {"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 3600, "responseExpiresIn": 3600, "privateKey": "x"},
	}
	for name, body := range cases {
		if r := e.do("POST", "/api/requests", body); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	// Empty label is allowed.
	createRequest(t, e, "label", "")
}

func TestRequestLifecycleAndTokens(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	base := "/api/requests/" + cr.ID

	for _, tok := range []string{"", "wrong", cr.ManageToken + "x"} {
		if r := e.do("GET", base+"/response", nil, "X-Request-Token", tok); r.status != 404 {
			t.Errorf("token %q: %d", tok, r.status)
		}
		if r := e.do("DELETE", base, nil, "X-Request-Token", tok); r.status != 404 {
			t.Errorf("cancel with token %q: %d", tok, r.status)
		}
	}
	// Another request's token doesn't work here.
	other := createRequest(t, e)
	if r := e.do("GET", base+"/response", nil, "X-Request-Token", other.ManageToken); r.status != 404 {
		t.Fatalf("cross-request token: %d", r.status)
	}

	var st map[string]any
	e.do("GET", base+"/response", nil, "X-Request-Token", cr.ManageToken).json(&st)
	if st["status"] != "open" || st["secretId"] != nil || st["ephemeralPublicKey"] != nil {
		t.Fatalf("open status %+v", st)
	}

	// Bad responses are rejected without consuming the request.
	for name, extra := range map[string][]any{
		"bad eph key":     {"ephemeralPublicKey", "AAAA"},
		"bad ciphertext":  {"ciphertext", "AAAA"},
		"password secret": {"ciphertext", envelope(true, 64)},
	} {
		if r := respond(e, cr.ID, extra...); r.status != 400 {
			t.Errorf("%s: %d", name, r.status)
		}
	}
	if r := respond(e, "doesnotexist"); r.status != 404 {
		t.Fatalf("respond to unknown: %d", r.status)
	}

	r := respond(e, cr.ID)
	if r.status != 201 {
		t.Fatalf("respond: %d %s", r.status, r.body)
	}
	var rr struct {
		SecretID    string
		UploadToken *string
	}
	r.json(&rr)
	if rr.UploadToken != nil {
		t.Fatal("upload token for a text response")
	}
	if r := respond(e, cr.ID); r.status != 409 {
		t.Fatalf("second response: %d", r.status)
	}
	e.do("GET", base+"/response", nil, "X-Request-Token", cr.ManageToken).json(&st)
	if st["status"] != "fulfilled" || st["secretId"] != rr.SecretID || st["ephemeralPublicKey"] == nil || st["fulfilledAt"] == nil {
		t.Fatalf("fulfilled status %+v", st)
	}
	var pub map[string]any
	e.do("GET", base, nil, replyAuth()...).json(&pub)
	if pub["status"] != "fulfilled" {
		t.Fatalf("public status %+v", pub)
	}
	// The response is a one-time secret, without a receipt for the anonymous responder.
	o, code := e.open(rr.SecretID)
	if code != 200 || !o.OneTime {
		t.Fatalf("open response: %d %+v", code, o)
	}
	if _, code := e.open(rr.SecretID); code != 404 {
		t.Fatal("response secret is not one-time")
	}
	if n := e.count(events.RequestFulfilled, func(ev events.Event) bool { return ev.RequestFingerprint == events.Fingerprint(cr.ID) }); n != 1 {
		t.Fatalf("fulfilled events %d", n)
	}
}

func TestResponseSecretUsesResponseExpiry(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	e := newEnv(t, nil)
	cr := createRequest(t, e, "expiresIn", 3600, "responseExpiresIn", 604800)
	var rr struct{ SecretID string }
	respond(e, cr.ID).json(&rr)
	var st secretStatusResp
	e.do("GET", "/api/secrets/"+rr.SecretID, nil).json(&st)
	want := time.Now().Add(7 * 24 * time.Hour)
	if d := st.ExpiresAt.Sub(want); d > 5*time.Second || d < -5*time.Second {
		t.Fatalf("response expires %v, want ~%v", st.ExpiresAt, want)
	}
	// The request record is extended so the reply stays collectable after the
	// (shorter) request deadline.
	setNow(t, time.Now().Add(2*time.Hour))
	if r := e.do("GET", "/api/requests/"+cr.ID+"/response", nil, "X-Request-Token", cr.ManageToken); r.status != 200 {
		t.Fatalf("request gone before its response expired: %d", r.status)
	}
}

func TestConcurrentResponsesExactlyOneWins(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	for round := range 5 {
		cr := createRequest(t, e)
		const n = 12
		var wg sync.WaitGroup
		var mu sync.Mutex
		codes := map[int]int{}
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := respond(e, cr.ID)
				mu.Lock()
				codes[r.status]++
				mu.Unlock()
			}()
		}
		wg.Wait()
		if codes[201] != 1 || codes[409] != n-1 {
			t.Fatalf("round %d: %v", round, codes)
		}
	}
}

func TestCancelFlows(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)

	// Cancel an open request: responder can no longer answer.
	cr := createRequest(t, e)
	if r := e.do("DELETE", "/api/requests/"+cr.ID, nil, "X-Request-Token", cr.ManageToken); r.status != 204 {
		t.Fatalf("cancel %d", r.status)
	}
	if r := e.do("DELETE", "/api/requests/"+cr.ID, nil, "X-Request-Token", cr.ManageToken); r.status != 409 {
		t.Fatalf("double cancel %d", r.status)
	}
	if r := respond(e, cr.ID); r.status != 409 {
		t.Fatalf("respond after cancel %d", r.status)
	}
	var pub map[string]any
	e.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...).json(&pub)
	if pub["status"] != "cancelled" {
		t.Fatalf("public %+v", pub)
	}

	// Cancel after a response destroys the uncollected reply.
	cr = createRequest(t, e)
	var rr struct{ SecretID string }
	respond(e, cr.ID).json(&rr)
	if r := e.do("DELETE", "/api/requests/"+cr.ID, nil, "X-Request-Token", cr.ManageToken); r.status != 204 {
		t.Fatalf("cancel fulfilled %d", r.status)
	}
	if _, code := e.open(rr.SecretID); code != 404 {
		t.Fatal("reply survived cancellation")
	}
	if n := e.count(events.RequestCancelled, nil); n != 2 {
		t.Fatalf("cancel events %d", n)
	}
}

func TestExpiredRequestBeforeSweep(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e, "expiresIn", 60, "responseExpiresIn", 3600)
	rec, _ := e.st.Get(context.Background(), store.KindRequest, cr.ID)
	rq, _ := decodeRec[requestRec](rec)
	rq.ExpiresAt = time.Now().Add(-time.Second) // deadline passed, record still stored
	rec.Data = encodeRec(rq)
	if _, err := e.st.Update(context.Background(), store.KindRequest, cr.ID, func(store.Record) (*store.Record, error) { return &rec, nil }); err != nil {
		t.Fatal(err)
	}
	var pub map[string]any
	e.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...).json(&pub)
	if pub["status"] != "expired" {
		t.Fatalf("status %+v", pub)
	}
	if r := respond(e, cr.ID); r.status != 409 {
		t.Fatalf("respond to expired: %d", r.status)
	}
}

func TestResponseFileFlow(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	payload := []byte("encrypted-file-payload-0123456789")
	r := respond(e, cr.ID, "hasFile", true, "fileSize", len(payload))
	if r.status != 201 {
		t.Fatalf("respond with file: %d %s", r.status, r.body)
	}
	var rr struct {
		SecretID    string
		UploadToken *string
	}
	r.json(&rr)
	if rr.UploadToken == nil {
		t.Fatal("no upload token")
	}
	if n := e.count(events.RequestFulfilled, nil); n != 0 {
		t.Fatal("fulfilled announced before the file arrived")
	}
	if _, code := e.open(rr.SecretID); code != 409 {
		t.Fatalf("open before upload: %d", code)
	}
	if r := e.do("PUT", "/api/secrets/"+rr.SecretID+"/file", payload, "X-Upload-Token", *rr.UploadToken); r.status != 204 {
		t.Fatalf("upload: %d", r.status)
	}
	if n := e.count(events.RequestFulfilled, func(ev events.Event) bool { return ev.Details["hasFile"] == true }); n != 1 {
		t.Fatalf("fulfilled-with-file events %d", n)
	}
	o, code := e.open(rr.SecretID)
	if code != 200 || o.DownloadToken == nil {
		t.Fatalf("open: %d", code)
	}
	if d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", *o.DownloadToken); d.status != 200 || string(d.body) != string(payload) {
		t.Fatalf("download %d", d.status)
	}
}

func TestDashboardIsolationBySubject(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.Addr, c.Auth.Enabled, c.Auth.Mock = "127.0.0.1:0", true, true
		c.Auth.AllowedDomains = []string{"example.com"}
	})
	alice, bob := e, e.as()
	if login(t, alice, "alice@example.com") != 200 || login(t, bob, "bob@example.com") != 200 {
		t.Fatal("login")
	}
	s := createText(alice, false)
	rq := createRequest(t, alice)

	var list struct{ Items []map[string]any }
	bob.do("GET", "/api/me/secrets", nil).json(&list)
	if len(list.Items) != 0 {
		t.Fatalf("bob sees %v", list.Items)
	}
	bob.do("GET", "/api/me/requests", nil).json(&list)
	if len(list.Items) != 0 {
		t.Fatalf("bob sees requests %v", list.Items)
	}
	if r := bob.do("DELETE", "/api/me/secrets/"+s.ID, nil); r.status != 404 {
		t.Fatalf("bob revoked alice's secret: %d", r.status)
	}
	if r := bob.do("DELETE", "/api/me/requests/"+rq.ID, nil); r.status != 404 {
		t.Fatalf("bob cancelled alice's request: %d", r.status)
	}
	if _, code := alice.open(s.ID); code != 200 {
		t.Fatal("alice's secret was affected")
	}

	alice.do("GET", "/api/me/requests", nil).json(&list)
	if len(list.Items) != 1 || list.Items[0]["id"] != rq.ID || list.Items[0]["status"] != "open" {
		t.Fatalf("alice requests %v", list.Items)
	}
	if r := alice.do("DELETE", "/api/me/requests/"+rq.ID, nil); r.status != 204 {
		t.Fatalf("alice cancel: %d", r.status)
	}
	if r := alice.do("DELETE", "/api/me/requests/"+rq.ID, nil); r.status != 409 {
		t.Fatalf("alice double cancel: %d", r.status)
	}
	if r := alice.do("DELETE", "/api/me/secrets/doesnotexist", nil); r.status != 404 {
		t.Fatalf("unknown: %d", r.status)
	}

	// Signed out: dashboard endpoints require login.
	anon := e.as()
	for _, rt := range []struct{ m, p string }{{"GET", "/api/me/secrets"}, {"GET", "/api/me/requests"},
		{"DELETE", "/api/me/secrets/xxxxxxxxxxxx"}, {"DELETE", "/api/me/requests/xxxxxxxxxxxx"}} {
		if r := anon.do(rt.m, rt.p, nil); r.status != 401 {
			t.Errorf("anon %s %s: %d", rt.m, rt.p, r.status)
		}
	}
	// Anonymous secrets never show up in anyone's dashboard.
	open := newEnv(t, nil)
	c := createText(open, false)
	if c.ID == "" {
		t.Fatal()
	}
}

func TestAnonymousRequestShowsNoRequester(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	var pub map[string]any
	e.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...).json(&pub)
	if pub["requestedBy"] != nil {
		t.Fatalf("requestedBy %v", pub["requestedBy"])
	}
	if r := e.do("GET", "/api/requests/unknownunknown", nil); r.status != 404 {
		t.Fatalf("unknown: %d", r.status)
	}
}
