package server

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

func TestCreateValidationMatrix(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Limits.MaxSecretBytes = 1024 })
	ok := envelope(false, 64)
	cases := []struct {
		name   string
		body   string
		ct     string
		status int
		code   string
	}{
		{"wrong content type", `{"ciphertext":"` + ok + `","expiresIn":3600}`, "text/plain", 415, "bad_request"},
		{"no content type", `{"ciphertext":"` + ok + `","expiresIn":3600}`, "", 415, "bad_request"},
		{"bad json", `{"ciphertext":`, "application/json", 400, "bad_request"},
		{"unknown field", `{"ciphertext":"` + ok + `","expiresIn":3600,"plaintext":"oops"}`, "application/json", 400, "bad_request"},
		{"wrong type", `{"ciphertext":"` + ok + `","expiresIn":"1h"}`, "application/json", 400, "bad_request"},
		{"body too large", `{"ciphertext":"` + strings.Repeat("A", 20000) + `","expiresIn":3600}`, "application/json", 413, "too_large"},
		{"ciphertext over limit", `{"ciphertext":"` + envelope(false, 1100) + `","expiresIn":3600}`, "application/json", 413, "too_large"},
		{"not base64url", `{"ciphertext":"!!!!","expiresIn":3600}`, "application/json", 400, "bad_request"},
		{"std base64 padding", `{"ciphertext":"` + ok + `==","expiresIn":3600}`, "application/json", 400, "bad_request"},
		{"empty ciphertext", `{"ciphertext":"","expiresIn":3600}`, "application/json", 400, "bad_request"},
		{"envelope too short", `{"ciphertext":"` + envelope(false, 20) + `","expiresIn":3600}`, "application/json", 400, "bad_request"},
		{"wrong version", `{"ciphertext":"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expiresIn":3600}`, "application/json", 400, "bad_request"},
		{"unknown flag bits", `{"ciphertext":"AQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expiresIn":3600}`, "application/json", 400, "bad_request"},
		{"password flag missing", `{"ciphertext":"` + ok + `","expiresIn":3600,"passwordProtected":true}`, "application/json", 400, "bad_request"},
		{"password flag unexpected", `{"ciphertext":"` + envelope(true, 64) + `","expiresIn":3600,"passwordProtected":false}`, "application/json", 400, "bad_request"},
		{"password envelope too short", `{"ciphertext":"` + envelope(true, 40) + `","expiresIn":3600,"passwordProtected":true}`, "application/json", 400, "bad_request"},
		{"expiry zero", `{"ciphertext":"` + ok + `","expiresIn":0}`, "application/json", 400, "bad_request"},
		{"expiry negative", `{"ciphertext":"` + ok + `","expiresIn":-3600}`, "application/json", 400, "bad_request"},
		{"expiry below custom min", `{"ciphertext":"` + ok + `","expiresIn":59}`, "application/json", 400, "bad_request"},
		{"expiry above max", `{"ciphertext":"` + ok + `","expiresIn":2592001}`, "application/json", 400, "bad_request"},
		{"expiry overflow", `{"ciphertext":"` + ok + `","expiresIn":9223372036854775807}`, "application/json", 400, "bad_request"},
		{"fileSize without hasFile", `{"ciphertext":"` + ok + `","expiresIn":3600,"fileSize":100}`, "application/json", 400, "bad_request"},
		{"file too small", `{"ciphertext":"` + ok + `","expiresIn":3600,"hasFile":true,"fileSize":15}`, "application/json", 400, "bad_request"},
		{"file size negative", `{"ciphertext":"` + ok + `","expiresIn":3600,"hasFile":true,"fileSize":-1}`, "application/json", 400, "bad_request"},
		{"file too large", `{"ciphertext":"` + ok + `","expiresIn":3600,"hasFile":true,"fileSize":104857601}`, "application/json", 413, "too_large"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			r := e.raw("POST", "/api/secrets", []byte(c.body), c.ct)
			if r.status != c.status {
				t.Fatalf("status %d (%s)", r.status, r.body)
			}
			if c.code != "" {
				var er apiErr
				r.json(&er)
				if er.Code != c.code || er.Error == "" {
					t.Fatalf("error body %s", r.body)
				}
			}
			if r.header.Get("Content-Type") != "application/json; charset=utf-8" {
				t.Fatalf("content type %q", r.header.Get("Content-Type"))
			}
		})
	}
}

func TestCustomExpiryBounds(t *testing.T) {
	t.Parallel()

	cases := []struct {
		custom bool
		secs   int64
		ok     bool
	}{
		{true, 60, true}, {true, 59, false}, {true, 2592000, true}, {true, 2592001, false}, {true, 12345, true},
		{false, 3600, true}, {false, 86400, true}, {false, 604800, true}, {false, 7200, false}, {false, 60, false},
	}
	for _, c := range cases {
		e := newEnv(t, func(cfg *config.Config) { cfg.Limits.AllowCustomExpiry = c.custom })
		r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": c.secs})
		if (r.status == 201) != c.ok {
			t.Errorf("custom=%v secs=%d: %d", c.custom, c.secs, r.status)
		}
		if r.status == 201 {
			var cr createSecretResp
			r.json(&cr)
			want := time.Now().Add(time.Duration(c.secs) * time.Second)
			if d := cr.ExpiresAt.Sub(want); d > 2*time.Second || d < -2*time.Second {
				t.Errorf("expiresAt %v, want ~%v", cr.ExpiresAt, want)
			}
		}
	}
}

func TestPasswordProtectedRoundTrip(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	ct := envelope(true, 80)
	r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": ct, "expiresIn": 3600, "passwordProtected": true, "oneTime": true})
	if r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	var c createSecretResp
	r.json(&c)
	var st secretStatusResp
	e.do("GET", "/api/secrets/"+c.ID, nil).json(&st)
	if !st.PasswordProtected || !st.OneTime || st.HasFile || !st.Ready {
		t.Fatalf("status %+v", st)
	}
	o, code := e.open(c.ID)
	if code != 200 || o.Ciphertext != ct || !o.PasswordProtected || o.DownloadURL != nil || o.DownloadToken != nil {
		t.Fatalf("open %d %+v", code, o)
	}
}

func TestStatusDoesNotBurnAndUnknownIDs(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	c := createText(e, true)
	for range 3 {
		if r := e.do("GET", "/api/secrets/"+c.ID, nil); r.status != 200 {
			t.Fatalf("status: %d", r.status)
		}
	}
	if _, code := e.open(c.ID); code != 200 {
		t.Fatal("status calls burned the secret")
	}
	for _, id := range []string{"doesnotexist", "AAAAAAAAAAAAAAAAAAAAAA", "%2e%2e", strings.Repeat("x", 300)} {
		for _, m := range []string{"GET /api/secrets/%s", "POST /api/secrets/%s/open", "GET /api/secrets/%s/file"} {
			parts := strings.SplitN(m, " ", 2)
			r := e.do(parts[0], strings.Replace(parts[1], "%s", id, 1), nil, "X-Download-Token", "x")
			if r.status != 404 {
				t.Errorf("%s %s: %d", parts[0], id, r.status)
			}
		}
	}
	if r := e.do("GET", "/api/nope", nil); r.status != 404 || !strings.Contains(string(r.body), "unknown endpoint") {
		t.Fatalf("unknown api route: %d %s", r.status, r.body)
	}
	if r := e.do("DELETE", "/api/secrets", nil); r.status != 404 && r.status != 405 {
		t.Fatalf("wrong method: %d", r.status)
	}
}

func TestConcurrentOpenMultiViewCountsEveryView(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	c := createText(e, false)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, code := e.open(c.ID); code != 200 {
				t.Errorf("open %d", code)
			}
		}()
	}
	wg.Wait()
	if rc := e.receipt(*c.ReceiptToken); rc.Views != 20 || rc.Status != statusViewed {
		t.Fatalf("receipt %+v", rc)
	}
	if n := e.count(events.SecretViewed, nil); n != 20 {
		t.Fatalf("viewed events %d", n)
	}
}

func TestReceiptLifecycle(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	e := newEnv(t, nil)

	// Missing / wrong tokens.
	if r := e.do("GET", "/api/receipts", nil); r.status != 401 {
		t.Fatalf("missing token: %d", r.status)
	}
	if r := e.do("GET", "/api/receipts", nil, "X-Receipt-Token", "wrong"); r.status != 404 {
		t.Fatalf("wrong token: %d", r.status)
	}
	if r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", "wrong"); r.status != 404 {
		t.Fatalf("revoke wrong token: %d", r.status)
	}

	// Multi-view: pending -> viewed (counts, timestamps) -> revoked.
	mv := createText(e, false)
	rc := e.receipt(*mv.ReceiptToken)
	if rc.Status != statusPending || rc.Views != 0 || rc.FirstViewedAt != nil || rc.OneTime || rc.SecretID != mv.ID {
		t.Fatalf("fresh %+v", rc)
	}
	e.open(mv.ID)
	time.Sleep(5 * time.Millisecond)
	e.open(mv.ID)
	rc = e.receipt(*mv.ReceiptToken)
	if rc.Status != statusViewed || rc.Views != 2 || rc.FirstViewedAt == nil || rc.LastViewedAt == nil || !rc.LastViewedAt.After(*rc.FirstViewedAt) {
		t.Fatalf("viewed %+v", rc)
	}
	if r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *mv.ReceiptToken); r.status != 204 {
		t.Fatalf("revoke %d", r.status)
	}
	if rc := e.receipt(*mv.ReceiptToken); rc.Status != statusRevoked || rc.Views != 2 {
		t.Fatalf("revoked %+v", rc)
	}
	if _, code := e.open(mv.ID); code != 404 {
		t.Fatal("revoked secret still opens")
	}
	if r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *mv.ReceiptToken); r.status != 409 {
		t.Fatalf("double revoke %d", r.status)
	}

	// One-time: pending -> burned; revoke after burn is a conflict.
	ot := createText(e, true)
	e.open(ot.ID)
	if rc := e.receipt(*ot.ReceiptToken); rc.Status != statusBurned || rc.Views != 1 || !rc.OneTime {
		t.Fatalf("burned %+v", rc)
	}
	if r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *ot.ReceiptToken); r.status != 409 {
		t.Fatalf("revoke after burn %d", r.status)
	}

	// Expired: reported as expired before the sweeper runs, persisted after,
	// and the receipt itself disappears after the retention window.
	ex := createText(e, false)
	setNow(t, time.Now().Add(2*time.Hour))
	e.srv.SweepOnce(context.Background())
	if rc := e.receipt(*ex.ReceiptToken); rc.Status != statusExpired {
		t.Fatalf("expired %+v", rc)
	}
	setNow(t, time.Now().Add(time.Hour+7*24*time.Hour+time.Minute))
	if r := e.do("GET", "/api/receipts", nil, "X-Receipt-Token", *ex.ReceiptToken); r.status != 404 {
		t.Fatalf("receipt survived retention: %d", r.status)
	}
	if n := e.count(events.ReceiptViewed, nil); n == 0 {
		t.Fatal("receipt views not audited")
	}
}

func TestReceiptStatusExpiredBeforeSweep(t *testing.T) {
	t.Parallel()

	rr := &receiptRec{Status: statusViewed, SecretExpiresAt: time.Now().Add(-time.Second)}
	if toReceiptResp("", rr).Status != statusExpired {
		t.Fatal("viewed+past expiry should read as expired")
	}
	rr.Status = statusBurned
	if toReceiptResp("", rr).Status != statusBurned {
		t.Fatal("terminal statuses must not be rewritten")
	}
}

func TestReceiptsDisabled(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Receipts.Enabled = false })
	c := createText(e, true)
	if c.ReceiptToken != nil {
		t.Fatal("receipt token issued while disabled")
	}
	if r := e.do("GET", "/api/receipts", nil, "X-Receipt-Token", "x"); r.status != 404 {
		t.Fatalf("receipts route: %d", r.status)
	}
	var cfg map[string]any
	e.do("GET", "/api/config", nil).json(&cfg)
	if subMap(t, cfg, "features")["receipts"] != false {
		t.Fatal("config advertises receipts")
	}
}

func TestReceiptsDisabledStillTrackedForSignedInUsers(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.Receipts.Enabled = false
		c.Addr, c.Auth.Enabled, c.Auth.Mock = "127.0.0.1:0", true, true
	})
	login(t, e, "dash@example.com")
	c := createText(e, false)
	if c.ReceiptToken != nil {
		t.Fatal("token returned while receipts disabled")
	}
	var list struct{ Items []receiptResp }
	e.do("GET", "/api/me/secrets", nil).json(&list)
	if len(list.Items) != 1 || list.Items[0].SecretID != c.ID {
		t.Fatalf("dashboard %+v", list)
	}
}

func TestFilesDisabled(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Files.Enabled = false })
	r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "hasFile": true, "fileSize": 100})
	if r.status != 400 || !strings.Contains(string(r.body), "disabled") {
		t.Fatalf("create file: %d %s", r.status, r.body)
	}
	if r := e.do("PUT", "/api/secrets/AAAAAAAAAAAAAAAAAAAAAA/file", []byte("x"), "X-Upload-Token", "t"); r.status != 404 {
		t.Fatalf("upload: %d", r.status)
	}
	if r := e.do("GET", "/api/secrets/AAAAAAAAAAAAAAAAAAAAAA/file", nil); r.status != 404 {
		t.Fatalf("download: %d", r.status)
	}
	var cfg map[string]any
	e.do("GET", "/api/config", nil).json(&cfg)
	if subMap(t, cfg, "features")["files"] != false {
		t.Fatal("config advertises files")
	}
}

func TestRequestsDisabled(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Requests.Enabled = false })
	for _, rt := range []struct{ m, p string }{
		{"POST", "/api/requests"}, {"GET", "/api/requests/xxxxxxxxxxxx"}, {"POST", "/api/requests/xxxxxxxxxxxx/response"},
		{"GET", "/api/requests/xxxxxxxxxxxx/response"}, {"DELETE", "/api/requests/xxxxxxxxxxxx"},
	} {
		r := e.do(rt.m, rt.p, map[string]any{}, "X-Request-Token", "t")
		if r.status != 404 || !strings.Contains(string(r.body), "disabled") {
			t.Errorf("%s %s: %d %s", rt.m, rt.p, r.status, r.body)
		}
	}
}

func TestReadOnlyEverywhere(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	c := createText(e, false)
	cr := createRequest(t, e)
	ro := newEnvWith(t, e.st, func(cfg *config.Config) { cfg.ReadOnly = true })
	for _, rt := range []struct {
		m, p string
		body any
	}{
		{"POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600}},
		{"POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 3600, "responseExpiresIn": 3600}},
		{"POST", "/api/requests/" + cr.ID + "/response", map[string]any{"ciphertext": envelope(false, 64), "ephemeralPublicKey": replyKeyMaterial(), "keyVersion": 1}},
		{"PUT", "/api/secrets/" + c.ID + "/file", []byte("0123456789abcdef")},
	} {
		r := ro.do(rt.m, rt.p, rt.body, "X-Upload-Token", "t")
		if r.status != 403 || !strings.Contains(string(r.body), "read_only") {
			t.Errorf("%s %s: %d %s", rt.m, rt.p, r.status, r.body)
		}
	}
	// Reading still works on the read-only replica sharing the store.
	if o, code := ro.open(c.ID); code != 200 || o.Ciphertext == "" {
		t.Fatalf("read-only open: %d", code)
	}
}

func TestConfigEndpoint(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.Theme.AppName, c.Theme.Footer, c.Theme.LogoURL = "Vault", "Internal use only", "https://cdn.example.com/logo.svg"
		c.Theme.CustomCSS, c.Theme.AssetsDir = "custom.css", t.TempDir()
		c.Limits.Expiries = []config.Duration{config.Duration(time.Hour)}
	})
	var cfg struct {
		AppName  string
		LogoURL  *string
		Footer   *string
		Theme    map[string]any
		Auth     map[string]any
		Limits   map[string]any
		Features map[string]any
		User     any
	}
	e.do("GET", "/api/config", nil).json(&cfg)
	if cfg.AppName != "Vault" || *cfg.Footer != "Internal use only" || *cfg.LogoURL != "https://cdn.example.com/logo.svg" ||
		cfg.Theme["customCss"] != "/branding/custom.css" || cfg.Auth["enabled"] != false || cfg.Auth["requireForCreate"] != false || cfg.User != nil {
		t.Fatalf("config %+v", cfg)
	}
	if exp, ok := cfg.Limits["expiries"].([]any); !ok || len(exp) != 1 || exp[0] != float64(3600) {
		t.Fatalf("expiries %v", cfg.Limits["expiries"])
	}
	for _, k := range []string{"maxSecretBytes", "maxFileBytes", "defaultExpiry", "maxExpiry", "allowCustomExpiry"} {
		if _, ok := cfg.Limits[k]; !ok {
			t.Errorf("limits.%s missing", k)
		}
	}
	var me map[string]any
	e.do("GET", "/api/me", nil).json(&me)
	if me["user"] != nil {
		t.Fatalf("me %+v", me)
	}
}

func TestCorruptRecordsDoNotPanic(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	exp := time.Now().Add(time.Hour)
	for _, rec := range []store.Record{
		{Kind: store.KindSecret, ID: "corruptcorrupt01", Data: []byte("{not json"), ExpiresAt: exp},
		{Kind: store.KindRequest, ID: "corruptcorrupt02", Data: []byte("[]"), ExpiresAt: exp},
	} {
		if err := e.st.Create(context.Background(), rec); err != nil {
			t.Fatal(err)
		}
	}
	for _, rt := range []struct{ m, p string }{
		{"GET", "/api/secrets/corruptcorrupt01"}, {"POST", "/api/secrets/corruptcorrupt01/open"},
		{"GET", "/api/secrets/corruptcorrupt01/file"}, {"GET", "/api/requests/corruptcorrupt02"},
	} {
		r := e.do(rt.m, rt.p, nil)
		if r.status < 400 || r.status == 0 {
			t.Errorf("%s %s: %d", rt.m, rt.p, r.status)
		}
	}
	e.srv.SweepOnce(context.Background())
}
