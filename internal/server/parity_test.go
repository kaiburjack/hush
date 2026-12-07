package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/mail/mailtest"
	"github.com/HBTGmbH/hush/internal/store"
)

// Tests for DESIGN §4 (Yopass parity): policies, restricted recipients,
// email codes, require-auth secrets, API tokens, require_for_all,
// notifications, request notes / key rotation and logout redirect.

const (
	parityKey   = "0123456789abcdef0123456789abcdef-test"
	parityToken = "ci-token-0123456789abcdef"
)

// parityEnv: mock OIDC (example.com may sign in), restricted recipients
// with email codes, SMTP into a fake server, and an API token "ci".
func parityEnv(t *testing.T, mutate func(*config.Config)) (*env, *mailtest.Server) {
	t.Helper()
	sink, err := mailtest.Start("127.0.0.1:0", mailtest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sink.Close(); err != nil {
			t.Error(err)
		}
	})
	e := newEnv(t, func(c *config.Config) {
		c.Addr, c.Auth.Enabled, c.Auth.Mock = "127.0.0.1:0", true, true
		c.Auth.AllowedDomains = []string{"example.com"}
		c.Auth.SessionKey = parityKey
		c.Auth.APITokens = []string{"ci:" + parityToken}
		c.RestrictedRecipients.Enabled, c.RestrictedRecipients.EmailCodes = true, true
		c.SMTP = config.SMTP{Host: "127.0.0.1", Port: sink.Port(), TLS: "none", From: "hush@example.com"}
		if mutate != nil {
			mutate(c)
		}
	})
	t.Cleanup(e.srv.Close) // runs before the sink closes
	return e, sink
}

// fresh returns a copy of e with an empty cookie jar (a new browser).
func (e *env) fresh(t *testing.T) *env {
	jar, _ := cookiejar.New(nil)
	c := *e
	c.t, c.client = t, &http.Client{Transport: testTransport, Jar: jar}
	return &c
}

// signedIn returns a new browser signed in as email.
func (e *env) signedIn(t *testing.T, email string) *env {
	t.Helper()
	c := e.fresh(t)
	if code := login(t, c, email); code != 200 {
		t.Fatalf("login %s: %d", email, code)
	}
	return c
}

func errCode(r resp) string {
	var v struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(r.body, &v); err != nil {
		return "(not JSON: " + string(r.body) + ")"
	}
	return v.Code
}

func secretBody(extra map[string]any) map[string]any {
	b := map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "oneTime": true}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

func mustCreate(t *testing.T, e *env, extra map[string]any, hdr ...string) createSecretResp {
	t.Helper()
	r := e.do("POST", "/api/secrets", secretBody(extra), hdr...)
	if r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	var c createSecretResp
	r.json(&c)
	return c
}

func loadSecret(t *testing.T, e *env, id string) *secretRec {
	t.Helper()
	rec, err := e.st.Get(context.Background(), store.KindSecret, id)
	if err != nil {
		t.Fatal(err)
	}
	sr, err := decodeRec[secretRec](rec)
	if err != nil {
		t.Fatal(err)
	}
	return sr
}

func mutateSecret(t *testing.T, e *env, id string, fn func(*secretRec)) {
	t.Helper()
	_, err := e.st.Update(context.Background(), store.KindSecret, id, func(rec store.Record) (*store.Record, error) {
		sr, err := decodeRec[secretRec](rec)
		if err != nil {
			return nil, err
		}
		fn(sr)
		rec.Data = encodeRec(sr)
		return &rec, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func bearer() []string { return []string{"Authorization", "Bearer " + parityToken} }

// waitEvents polls the audit log until n events match.
func waitEvents(t *testing.T, e *env, n int, match func(events.Event) bool) []events.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var got []events.Event
		for _, ev := range e.audit.events() {
			if match(ev) {
				got = append(got, ev)
			}
		}
		if len(got) >= n || time.Now().After(deadline) {
			if len(got) < n {
				t.Fatalf("want %d events, have %d", n, len(got))
			}
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func ofType(ty events.Type, id string) func(events.Event) bool {
	return func(ev events.Event) bool {
		return ev.Type == ty && (id == "" || ev.SecretFingerprint == events.Fingerprint(id))
	}
}

// ---- create validation ----

func TestParityCreateValidation(t *testing.T) {
	t.Parallel()

	noAuth := func(c *config.Config) {
		c.Auth.Enabled, c.Auth.APITokens = false, nil
		c.RestrictedRecipients = config.RestrictedRecipients{}
		c.SMTP.Host = ""
	}
	openCreate := func(c *config.Config) { c.Auth.RequireForCreate, c.Auth.APITokens = false, nil }
	cases := []struct {
		name   string
		mut    func(*config.Config)
		who    string // "" anonymous
		extra  map[string]any
		status int
		msg    string
	}{
		{"force one-time refuses multi-view", func(c *config.Config) { c.Policy.ForceOneTime = true }, "alice", map[string]any{"oneTime": false}, 400, "one-time"},
		{"force one-time accepts one-time", func(c *config.Config) { c.Policy.ForceOneTime = true }, "alice", nil, 201, ""},
		{"force expiry mismatch", func(c *config.Config) { c.Policy.ForceExpiry = config.Duration(24 * time.Hour) }, "alice", nil, 400, "server policy"},
		{"force expiry match", func(c *config.Config) { c.Policy.ForceExpiry = config.Duration(24 * time.Hour) }, "alice", map[string]any{"expiresIn": 86400}, 201, ""},
		{"below min expiry", func(c *config.Config) {
			c.Limits.AllowCustomExpiry, c.Policy.MinExpiry = true, config.Duration(10*time.Minute)
		}, "alice", map[string]any{"expiresIn": 300}, 400, "expiry"},
		{"at min expiry", func(c *config.Config) {
			c.Limits.AllowCustomExpiry, c.Policy.MinExpiry = true, config.Duration(10*time.Minute)
		}, "alice", map[string]any{"expiresIn": 600}, 201, ""},
		{"requireAuth without auth", noAuth, "", map[string]any{"requireAuth": true}, 400, "requireAuth"},
		{"requireAuth anonymous ok", func(c *config.Config) { c.Auth.RequireForCreate, c.Auth.APITokens = false, nil }, "", map[string]any{"requireAuth": true}, 201, ""},
		{"recipient while disabled", func(c *config.Config) { c.RestrictedRecipients = config.RestrictedRecipients{} }, "alice", map[string]any{"recipient": "bob@example.com"}, 400, "disabled"},
		{"recipient anonymous", openCreate, "", map[string]any{"recipient": "bob@example.com"}, 401, "sign in"},
		{"recipient no at", nil, "alice", map[string]any{"recipient": "bob"}, 400, "plain email"},
		{"recipient empty local", nil, "alice", map[string]any{"recipient": "@example.com"}, 400, "plain email"},
		{"recipient empty domain", nil, "alice", map[string]any{"recipient": "bob@"}, 400, "plain email"},
		{"recipient two at", nil, "alice", map[string]any{"recipient": "b@x@example.com"}, 400, "plain email"},
		{"recipient space", nil, "alice", map[string]any{"recipient": "b ob@example.com"}, 400, "plain email"},
		{"recipient display name", nil, "alice", map[string]any{"recipient": "Bob <bob@example.com>"}, 400, "plain email"},
		{"recipient header injection", nil, "alice", map[string]any{"recipient": "bob@example.com\r\nBcc: eve@evil.test"}, 400, "plain email"},
		{"recipient non-ascii", nil, "alice", map[string]any{"recipient": "bób@example.com"}, 400, "plain email"},
		{"recipient too long", nil, "alice", map[string]any{"recipient": strings.Repeat("a", 250) + "@example.com"}, 400, "plain email"},
		{"recipient outside domains without codes", func(c *config.Config) { c.RestrictedRecipients.EmailCodes = false }, "alice",
			map[string]any{"recipient": "bob@partner.test"}, 400, "can't sign in"},
		{"recipient outside domains with codes", nil, "alice", map[string]any{"recipient": "bob@partner.test"}, 201, ""},
		{"recipient inside domains", nil, "alice", map[string]any{"recipient": "Bob@Example.com"}, 201, ""},
		{"notifyLabel without notify", nil, "alice", map[string]any{"notifyLabel": "x"}, 400, "notifyLabel requires notify"},
		{"notify without smtp", func(c *config.Config) { c.RestrictedRecipients.EmailCodes, c.SMTP.Host = false, "" }, "alice",
			map[string]any{"notify": true}, 400, "not configured"},
		{"notify anonymous", openCreate, "", map[string]any{"notify": true}, 400, "sign in"},
		{"notify by API token", nil, "service", map[string]any{"notify": true}, 400, "sign in"},
		{"notify without receipts", func(c *config.Config) { c.Receipts.Enabled = false }, "alice", map[string]any{"notify": true}, 400, "receipts"},
		{"notify label too long", nil, "alice", map[string]any{"notify": true, "notifyLabel": strings.Repeat("x", 101)}, 400, "notifyLabel"},
		{"notify label control char", nil, "alice", map[string]any{"notify": true, "notifyLabel": "a\nBcc: x"}, 400, "notifyLabel"},
		{"notify label 100 runes", nil, "alice", map[string]any{"notify": true, "notifyLabel": strings.Repeat("é", 100)}, 201, ""},
		{"notify ok", nil, "alice", map[string]any{"notify": true}, 201, ""},
		{"service may restrict", nil, "service", map[string]any{"recipient": "bob@example.com"}, 201, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e, _ := parityEnv(t, tc.mut)
			c, hdr := e.fresh(t), []string(nil)
			switch tc.who {
			case "alice":
				c = e.signedIn(t, "alice@example.com")
			case "service":
				hdr = bearer()
			}
			r := c.do("POST", "/api/secrets", secretBody(tc.extra), hdr...)
			if r.status != tc.status || !strings.Contains(string(r.body), tc.msg) {
				t.Fatalf("got %d %s, want %d containing %q", r.status, r.body, tc.status, tc.msg)
			}
			if r.status == 201 {
				var cr createSecretResp
				r.json(&cr)
				_, restricted := tc.extra["recipient"]
				if cr.Restricted != restricted {
					t.Fatalf("restricted flag %v", cr.Restricted)
				}
			}
		})
	}
}

func TestReceiptFlag(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		mut     func(*config.Config)
		receipt any
		want    bool
	}{
		{"default on", nil, nil, true},
		{"opt out", nil, false, false},
		{"opt in", nil, true, true},
		{"policy default off", func(c *config.Config) { c.Policy.DefaultReadReceipt = false }, nil, false},
		{"policy off, opt in", func(c *config.Config) { c.Policy.DefaultReadReceipt = false }, true, true},
		{"receipts disabled", func(c *config.Config) { c.Receipts.Enabled = false }, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e, _ := parityEnv(t, tc.mut)
			alice := e.signedIn(t, "alice@example.com")
			extra := map[string]any{}
			if tc.receipt != nil {
				extra["receipt"] = tc.receipt
			}
			c := mustCreate(t, alice, extra)
			if (c.ReceiptToken != nil) != tc.want {
				t.Fatalf("receipt token %v", c.ReceiptToken)
			}
			// The owner's dashboard still tracks it.
			var mine struct{ Items []map[string]any }
			alice.do("GET", "/api/me/secrets", nil).json(&mine)
			if len(mine.Items) != 1 {
				t.Fatalf("dashboard %+v", mine)
			}
		})
	}
}

// ---- restricted recipients ----

func TestRestrictedAccessMatrix(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	bob := e.signedIn(t, "bob@example.com")
	carol := e.signedIn(t, "carol@example.com")
	anon := e.fresh(t)
	c := mustCreate(t, alice, map[string]any{"recipient": "BOB@example.com", "oneTime": false})

	var st secretStatusResp
	anon.do("GET", "/api/secrets/"+c.ID, nil).json(&st)
	if !st.Restricted || st.RequireAuth {
		t.Fatalf("status %+v", st)
	}
	steps := []struct {
		name   string
		who    *env
		hdr    []string
		status int
		code   string
	}{
		{"anonymous", anon, nil, 401, "recipient_required"},
		{"other user", carol, nil, 403, "not_recipient"},
		{"api token", anon, bearer(), 403, "not_recipient"},
		{"api token with recipient session", bob, bearer(), 403, "not_recipient"},
		{"bad api token", bob, []string{"Authorization", "Bearer nope-nope-nope-nope"}, 401, "unauthorized"},
		{"recipient", bob, nil, 200, ""},
		{"recipient again (multi-view)", bob, nil, 200, ""},
		{"sender", alice, nil, 200, ""},
		{"other user after views", carol, nil, 403, "not_recipient"},
	}
	for _, s := range steps {
		r := s.who.do("POST", "/api/secrets/"+c.ID+"/open", nil, s.hdr...)
		if r.status != s.status || (s.code != "" && errCode(r) != s.code) {
			t.Fatalf("%s: %d %s", s.name, r.status, r.body)
		}
	}
	sr := loadSecret(t, e, c.ID)
	if len(sr.RecipientSub) != 64 {
		t.Fatalf("recipient not pinned as an HMAC: %q", sr.RecipientSub)
	}
	// Another account with the same address (different subject) is refused.
	mutateSecret(t, e, c.ID, func(s *secretRec) { s.RecipientSub = "another-subject" })
	if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 403 || errCode(r) != "not_recipient" {
		t.Fatalf("pinned to other subject: %d %s", r.status, r.body)
	}
	// The sender is never locked out by pinning.
	if r := alice.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 200 {
		t.Fatalf("sender after pin: %d", r.status)
	}

	var rc receiptResp
	alice.do("GET", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken).json(&rc)
	if !rc.Restricted || rc.ViewerEmail == nil || *rc.ViewerEmail != "bob@example.com" || rc.AccessMethod == nil || *rc.AccessMethod != "oidc" {
		t.Fatalf("receipt %+v", rc)
	}
	views := waitEvents(t, e, 1, ofType(events.SecretViewed, c.ID))
	if d := views[0].Details; d["userEmail"] != "bob@example.com" || d["accessMethod"] != "oidc" || d["restricted"] != true {
		t.Fatalf("view event %+v", views[0])
	}
	denied := map[string]int{}
	for _, ev := range e.audit.events() {
		if ev.Type == events.AccessDenied && ev.SecretFingerprint == events.Fingerprint(c.ID) {
			reason, _ := ev.Details["reason"].(string) // a missing reason counts as ""
			denied[reason]++
		}
	}
	if denied["recipient_required"] != 1 || denied["not_recipient"] < 4 {
		t.Fatalf("denials %v", denied)
	}
}

func TestRestrictedRefusalsNeverBurn(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	bob := e.signedIn(t, "bob@example.com")
	carol := e.signedIn(t, "carol@example.com")
	c := mustCreate(t, alice, map[string]any{"recipient": "bob@example.com"}) // one-time
	for i, who := range []*env{e.fresh(t), carol, e.fresh(t)} {
		var hdr []string
		if i == 2 {
			hdr = bearer()
		}
		if r := who.do("POST", "/api/secrets/"+c.ID+"/open", nil, hdr...); r.status == 200 || r.status == 404 {
			t.Fatalf("refusal %d: %d", i, r.status)
		}
	}
	if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 200 {
		t.Fatalf("recipient after refusals: %d %s", r.status, r.body)
	}
	if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 404 {
		t.Fatalf("one-time restricted secret opened twice: %d", r.status)
	}
}

func TestRestrictedFailsClosed(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, e *env, id, otherID string){
		"corrupted": func(t *testing.T, e *env, id, _ string) {
			mutateSecret(t, e, id, func(s *secretRec) { s.PII[len(s.PII)-1] ^= 1 })
		},
		"moved from another secret": func(t *testing.T, e *env, id, other string) {
			pii := loadSecret(t, e, other).PII
			mutateSecret(t, e, id, func(s *secretRec) { s.PII = pii })
		},
		"missing": func(t *testing.T, e *env, id, _ string) {
			mutateSecret(t, e, id, func(s *secretRec) { s.PII = nil })
		},
		"bad version": func(t *testing.T, e *env, id, _ string) {
			mutateSecret(t, e, id, func(s *secretRec) { s.PII[0] = 9 })
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			e, _ := parityEnv(t, nil)
			alice := e.signedIn(t, "alice@example.com")
			bob := e.signedIn(t, "bob@example.com")
			c := mustCreate(t, alice, map[string]any{"recipient": "bob@example.com"})
			other := mustCreate(t, alice, map[string]any{"recipient": "bob@example.com"})
			breakIt(t, e, c.ID, other.ID)
			for _, who := range []*env{bob, alice} {
				if r := who.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 403 || errCode(r) != "not_recipient" {
					t.Fatalf("undecryptable recipient: %d %s", r.status, r.body)
				}
			}
			if loadSecret(t, e, c.ID).Ciphertext == nil {
				t.Fatal("refusal burned the secret")
			}
		})
	}
	t.Run("session_key changed", func(t *testing.T) {
		t.Parallel()

		e, _ := parityEnv(t, nil)
		alice := e.signedIn(t, "alice@example.com")
		c := mustCreate(t, alice, map[string]any{"recipient": "bob@example.com"})
		e2 := newEnvWith(t, e.st, func(cfg *config.Config) {
			cfg.Addr, cfg.Auth.Enabled, cfg.Auth.Mock = "127.0.0.1:0", true, true
			cfg.Auth.AllowedDomains = []string{"example.com"}
			cfg.Auth.SessionKey = parityKey + "-rotated"
			cfg.RestrictedRecipients.Enabled = true
		})
		bob := e2.signedIn(t, "bob@example.com")
		if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 403 {
			t.Fatalf("after key change: %d %s", r.status, r.body)
		}
	})
}

func TestPIINotStoredInPlaintext(t *testing.T) {
	t.Parallel()

	e, sink := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	bob := e.signedIn(t, "bob@example.com")
	c := mustCreate(t, alice, map[string]any{"recipient": "bob@example.com", "notify": true, "notifyLabel": "LabelXYZ", "oneTime": false})
	var rq struct{ ID, ManageToken string }
	alice.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600, "notify": true}).json(&rq)
	if rq.ID == "" {
		t.Fatal("request not created")
	}
	ctx := context.Background()
	dump := func() []byte {
		var all []byte
		for _, k := range []struct {
			kind store.Kind
			id   string
		}{{store.KindSecret, c.ID}, {store.KindReceipt, receiptID(*c.ReceiptToken)}} {
			rec, err := e.st.Get(ctx, k.kind, k.id)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, rec.Data...)
			all = append(all, rec.Owner...)
		}
		// A request keeps its creator (shown to responders, as before §4);
		// only the notification address is personal data here.
		rec, _ := e.st.Get(ctx, store.KindRequest, rq.ID)
		r, _ := decodeRec[requestRec](rec)
		return append(all, r.Notify...)
	}
	check := func(when string) {
		d := dump()
		for _, needle := range []string{"bob@example.com", "alice@example.com", "LabelXYZ", "bob@", "alice@"} {
			if bytes.Contains(bytes.ToLower(d), []byte(strings.ToLower(needle))) {
				t.Fatalf("%s: %q stored in plaintext", when, needle)
			}
		}
	}
	check("after create")
	if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 200 {
		t.Fatal(r.status)
	}
	sink.Wait(1, 5*time.Second)
	check("after view")
	rr, _ := e.st.Get(ctx, store.KindReceipt, receiptID(*c.ReceiptToken))
	r, _ := decodeRec[receiptRec](rr)
	if r.Viewer == nil || r.Notify != nil {
		t.Fatalf("receipt after view: viewer %v notify %v", r.Viewer != nil, r.Notify != nil)
	}
}

// ---- require-auth secrets ----

func TestRequireAuthSecret(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, nil)
	anon := e.fresh(t)
	c := mustCreate(t, e.signedIn(t, "alice@example.com"), map[string]any{"requireAuth": true})
	var st secretStatusResp
	anon.do("GET", "/api/secrets/"+c.ID, nil).json(&st)
	if !st.RequireAuth || st.Restricted {
		t.Fatalf("status %+v", st)
	}
	if r := anon.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 401 || errCode(r) != "unauthorized" {
		t.Fatalf("anonymous: %d %s", r.status, r.body)
	}
	if r := anon.do("POST", "/api/secrets/"+c.ID+"/open", nil, bearer()...); r.status != 401 {
		t.Fatalf("api token: %d %s", r.status, r.body)
	}
	carol := e.signedIn(t, "carol@example.com") // any signed-in user
	if r := carol.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 200 {
		t.Fatalf("signed in: %d %s", r.status, r.body)
	}
	if r := carol.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 404 {
		t.Fatalf("not burned: %d", r.status)
	}
	if ev := waitEvents(t, e, 1, ofType(events.AccessDenied, c.ID)); ev[0].Details["reason"] != "login_required" {
		t.Fatalf("denial %+v", ev[0])
	}
}

// ---- email codes ----

var codeRE = regexp.MustCompile(`(?m)^ {4}(\d{6})$`)

// requestCode asks for a code and returns it from the n-th mail.
func requestCode(t *testing.T, c *env, sink *mailtest.Server, id, email string, n int) string {
	t.Helper()
	if r := c.do("POST", "/api/secrets/"+id+"/code", map[string]any{"email": email}); r.status != 202 {
		t.Fatalf("code request: %d %s", r.status, r.body)
	}
	msgs := sink.Wait(n, 5*time.Second)
	if len(msgs) < n {
		t.Fatalf("want %d mails, have %d", n, len(msgs))
	}
	m := codeRE.FindStringSubmatch(msgs[n-1].Text)
	if m == nil {
		t.Fatalf("no code in %q", msgs[n-1].Text)
	}
	return m[1]
}

func verify(c *env, id, email, code string) resp {
	return c.do("POST", "/api/secrets/"+id+"/code/verify", map[string]any{"email": email, "code": code})
}

func TestEmailCodeFlow(t *testing.T) {
	t.Parallel()

	e, sink := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	c := mustCreate(t, alice, map[string]any{"recipient": "Bob@Partner.test"})
	bob := e.fresh(t)
	if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 401 || errCode(r) != "recipient_required" {
		t.Fatalf("before code: %d %s", r.status, r.body)
	}

	// Indistinguishable answers for recipient, non-recipient, unknown secret.
	var bodies [][]byte
	for _, req := range []struct{ id, email string }{{c.ID, "eve@partner.test"}, {"AAAAAAAAAAAAAAAAAAAAAA", "bob@partner.test"}, {c.ID, "bob@partner.test"}} {
		r := bob.do("POST", "/api/secrets/"+req.id+"/code", map[string]any{"email": req.email})
		if r.status != 202 {
			t.Fatalf("code request %+v: %d", req, r.status)
		}
		bodies = append(bodies, r.body)
	}
	if !bytes.Equal(bodies[0], bodies[1]) || !bytes.Equal(bodies[0], bodies[2]) {
		t.Fatalf("responses differ: %q", bodies)
	}
	reqs := waitEvents(t, e, 3, ofType(events.SecretCodeRequested, ""))
	msgs := sink.Wait(1, 5*time.Second)
	if len(msgs) != 1 || len(sink.Messages()) != 1 || msgs[0].To[0] != "bob@partner.test" {
		t.Fatalf("mails %+v", sink.Messages())
	}
	sent := 0
	for _, ev := range reqs {
		if ev.Details["sent"] == true {
			sent++
		}
	}
	if sent != 1 {
		t.Fatalf("code events %+v", reqs)
	}
	m := msgs[0]
	code := codeRE.FindStringSubmatch(m.Text)[1]
	for _, bad := range []string{c.ID, "/s/", "#"} {
		if strings.Contains(m.Text, bad) || strings.Contains(m.Subject, bad) || strings.Contains(string(m.Raw), bad) {
			t.Fatalf("code mail contains %q: %s", bad, m.Raw)
		}
	}

	// Wrong address with the right code, and a wrong code: same refusal.
	r1, r2 := verify(bob, c.ID, "eve@partner.test", code), verify(bob, c.ID, "bob@partner.test", "000000")
	if code == "000000" {
		r2 = verify(bob, c.ID, "bob@partner.test", "111111")
	}
	if r1.status != 403 || r2.status != 403 || !bytes.Equal(r1.body, r2.body) || errCode(r1) != "invalid_code" {
		t.Fatalf("refusals: %d %s / %d %s", r1.status, r1.body, r2.status, r2.body)
	}

	r := verify(bob, c.ID, "BOB@partner.test", code)
	if r.status != 204 {
		t.Fatalf("verify: %d %s", r.status, r.body)
	}
	ck := (&http.Response{Header: r.header}).Cookies()
	if len(ck) != 1 || ck[0].Name != "hush_grant_"+c.ID || ck[0].Path != "/api/secrets/"+c.ID || !ck[0].HttpOnly ||
		ck[0].SameSite != http.SameSiteStrictMode || ck[0].MaxAge != 900 {
		t.Fatalf("grant cookie %+v", ck)
	}
	if r := verify(e.fresh(t), c.ID, "bob@partner.test", code); r.status != 403 {
		t.Fatalf("code reused: %d", r.status)
	}

	if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 200 {
		t.Fatalf("open with grant: %d %s", r.status, r.body)
	}
	var rc receiptResp
	alice.do("GET", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken).json(&rc)
	if rc.AccessMethod == nil || *rc.AccessMethod != "email_code" || rc.ViewerEmail == nil || *rc.ViewerEmail != "bob@partner.test" {
		t.Fatalf("receipt %+v", rc)
	}
	waitEvents(t, e, 1, ofType(events.SecretCodeVerified, c.ID))
}

func TestGrantScopedToOneSecret(t *testing.T) {
	t.Parallel()

	e, sink := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	a := mustCreate(t, alice, map[string]any{"recipient": "bob@partner.test"})
	b := mustCreate(t, alice, map[string]any{"recipient": "bob@partner.test"})
	bob := e.fresh(t)
	r := verify(bob, a.ID, "bob@partner.test", requestCode(t, bob, sink, a.ID, "bob@partner.test", 1))
	if r.status != 204 {
		t.Fatalf("verify: %d", r.status)
	}
	grantA := (&http.Response{Header: r.header}).Cookies()[0].Value
	session := sessionCookie(alice).Value

	raw := func(id, cookie string) int {
		req := newRequest(t, "POST", e.ts.URL+"/api/secrets/"+id+"/open", nil)
		req.Header.Set("X-Hush-Client", "1")
		req.Header.Set("Cookie", cookie)
		return fetch(t, testClient, req).status
	}
	for name, cookie := range map[string]string{
		"A's grant under B's name":   "hush_grant_" + b.ID + "=" + grantA,
		"A's grant on B's path":      "hush_grant_" + a.ID + "=" + grantA,
		"forged grant":               "hush_grant_" + b.ID + "=AAAA.BBBB",
		"session cookie as a grant":  "hush_grant_" + b.ID + "=" + session,
		"grant with truncated value": "hush_grant_" + b.ID + "=" + grantA[:len(grantA)-2],
	} {
		if got := raw(b.ID, cookie); got != 401 {
			t.Errorf("%s: %d", name, got)
		}
	}
	if got := raw(a.ID, "hush_grant_"+a.ID+"="+grantA); got != 200 {
		t.Fatalf("A with its own grant: %d", got)
	}
}

func TestEmailCodeLimits(t *testing.T) {
	t.Parallel()

	const rcpt = "bob@partner.test"
	wrong := func(code string) string {
		if code == "999999" {
			return "999998"
		}
		return "999999"
	}
	cases := []struct {
		name string
		run  func(t *testing.T, e *env, sink *mailtest.Server, id string)
	}{
		{"burned after 5 wrong guesses", func(t *testing.T, e *env, sink *mailtest.Server, id string) {
			b := e.fresh(t)
			code := requestCode(t, b, sink, id, rcpt, 1)
			for range 5 {
				if r := verify(b, id, rcpt, wrong(code)); r.status != 403 {
					t.Fatal(r.status)
				}
			}
			if r := verify(b, id, rcpt, code); r.status != 403 {
				t.Fatalf("code survived 5 wrong guesses: %d", r.status)
			}
			ev := waitEvents(t, e, 6, ofType(events.SecretCodeFailed, id))
			if ev[4].Details["burned"] != true || ev[5].Details["counted"] != false {
				t.Fatalf("events %+v", ev)
			}
		}},
		{"4 wrong guesses then right", func(t *testing.T, e *env, sink *mailtest.Server, id string) {
			b := e.fresh(t)
			code := requestCode(t, b, sink, id, rcpt, 1)
			for range 4 {
				verify(b, id, rcpt, wrong(code))
			}
			if r := verify(b, id, rcpt, code); r.status != 204 {
				t.Fatalf("%d", r.status)
			}
		}},
		{"guesses with another address don't count", func(t *testing.T, e *env, sink *mailtest.Server, id string) {
			b := e.fresh(t)
			code := requestCode(t, b, sink, id, rcpt, 1)
			for range 10 {
				verify(b, id, "eve@partner.test", wrong(code))
			}
			if r := verify(b, id, rcpt, code); r.status != 204 {
				t.Fatalf("%d", r.status)
			}
		}},
		{"malformed codes are refused and not counted", func(t *testing.T, e *env, sink *mailtest.Server, id string) {
			b := e.fresh(t)
			code := requestCode(t, b, sink, id, rcpt, 1)
			for _, bad := range []string{"", "12345", "1234567", "abcdef", "12 456", "１２３４５６"} {
				for range 2 {
					if r := verify(b, id, rcpt, bad); r.status != 403 {
						t.Fatalf("%q: %d", bad, r.status)
					}
				}
			}
			if r := verify(b, id, rcpt, code); r.status != 204 {
				t.Fatalf("%d", r.status)
			}
		}},
		{"expired", func(t *testing.T, e *env, sink *mailtest.Server, id string) {
			b := e.fresh(t)
			code := requestCode(t, b, sink, id, rcpt, 1)
			mutateSecret(t, e, id, func(s *secretRec) { s.CodeExp = time.Now().Add(-time.Second) })
			if r := verify(b, id, rcpt, code); r.status != 403 {
				t.Fatalf("expired code: %d", r.status)
			}
		}},
		{"expires after 10 minutes", func(t *testing.T, e *env, sink *mailtest.Server, id string) {
			requestCode(t, e.fresh(t), sink, id, rcpt, 1)
			exp := loadSecret(t, e, id).CodeExp
			if d := time.Until(exp); d < 9*time.Minute || d > 10*time.Minute {
				t.Fatalf("ttl %v", d)
			}
		}},
		{"a new code replaces the old", func(t *testing.T, e *env, sink *mailtest.Server, id string) {
			b := e.fresh(t)
			first := requestCode(t, b, sink, id, rcpt, 1)
			second := requestCode(t, b, sink, id, rcpt, 2)
			if first != second {
				if r := verify(b, id, rcpt, first); r.status != 403 {
					t.Fatalf("old code still valid: %d", r.status)
				}
			}
			if r := verify(b, id, rcpt, second); r.status != 204 {
				t.Fatalf("%d", r.status)
			}
		}},
		{"3 per 10 minutes", func(t *testing.T, e *env, sink *mailtest.Server, id string) {
			b := e.fresh(t)
			for i := range 4 {
				if r := b.do("POST", "/api/secrets/"+id+"/code", map[string]any{"email": rcpt}); r.status != 202 {
					t.Fatalf("request %d: %d", i, r.status)
				}
			}
			ev := waitEvents(t, e, 4, ofType(events.SecretCodeRequested, id))
			limited := 0
			for _, x := range ev {
				if x.Details["reason"] == "limit" {
					limited++
				}
			}
			if limited != 1 || len(sink.Wait(3, 5*time.Second)) != 3 || len(sink.Messages()) != 3 {
				t.Fatalf("limited %d, mails %d", limited, len(sink.Messages()))
			}
			// The window slides.
			mutateSecret(t, e, id, func(s *secretRec) {
				for i := range s.CodeSends {
					s.CodeSends[i] = s.CodeSends[i].Add(-11 * time.Minute)
				}
			})
			requestCode(t, b, sink, id, rcpt, 4)
		}},
		{"10 per secret", func(t *testing.T, e *env, sink *mailtest.Server, id string) {
			mutateSecret(t, e, id, func(s *secretRec) { s.CodeTotal, s.CodeSends = 10, nil })
			e.fresh(t).do("POST", "/api/secrets/"+id+"/code", map[string]any{"email": rcpt})
			ev := waitEvents(t, e, 1, ofType(events.SecretCodeRequested, id))
			if ev[0].Details["reason"] != "limit" || len(sink.Messages()) != 0 {
				t.Fatalf("%+v", ev[0])
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e, sink := parityEnv(t, nil)
			c := mustCreate(t, e.signedIn(t, "alice@example.com"), map[string]any{"recipient": rcpt})
			tc.run(t, e, sink, c.ID)
		})
	}
}

func TestEmailCodeRefusedCases(t *testing.T) {
	t.Parallel()

	t.Run("recipient who can sign in", func(t *testing.T) {
		t.Parallel()

		e, sink := parityEnv(t, nil)
		c := mustCreate(t, e.signedIn(t, "alice@example.com"), map[string]any{"recipient": "bob@example.com"})
		e.fresh(t).do("POST", "/api/secrets/"+c.ID+"/code", map[string]any{"email": "bob@example.com"})
		ev := waitEvents(t, e, 1, ofType(events.SecretCodeRequested, c.ID))
		if ev[0].Details["reason"] != "must_sign_in" || len(sink.Messages()) != 0 {
			t.Fatalf("%+v", ev[0])
		}
	})
	t.Run("unrestricted secret", func(t *testing.T) {
		t.Parallel()

		e, sink := parityEnv(t, nil)
		c := mustCreate(t, e.signedIn(t, "alice@example.com"), nil)
		if r := e.fresh(t).do("POST", "/api/secrets/"+c.ID+"/code", map[string]any{"email": "bob@partner.test"}); r.status != 202 {
			t.Fatal(r.status)
		}
		ev := waitEvents(t, e, 1, ofType(events.SecretCodeRequested, c.ID))
		if ev[0].Details["reason"] != "not_restricted" || len(sink.Messages()) != 0 {
			t.Fatalf("%+v", ev[0])
		}
	})
	t.Run("bad email", func(t *testing.T) {
		t.Parallel()

		e, _ := parityEnv(t, nil)
		for _, em := range []string{"", "x", "a@b\r\nBcc: c@d"} {
			if r := e.fresh(t).do("POST", "/api/secrets/AAAAAAAAAAAAAAAAAAAAAA/code", map[string]any{"email": em}); r.status != 400 {
				t.Fatalf("%q: %d", em, r.status)
			}
		}
	})
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()

		e, _ := parityEnv(t, func(c *config.Config) { c.RestrictedRecipients.EmailCodes = false })
		for _, p := range []string{"/code", "/code/verify"} {
			if r := e.fresh(t).do("POST", "/api/secrets/AAAAAAAAAAAAAAAAAAAAAA"+p, map[string]any{"email": "a@b.c", "code": "123456"}); r.status != 404 {
				t.Fatalf("%s: %d", p, r.status)
			}
		}
	})
	t.Run("grant ignored when codes are disabled", func(t *testing.T) {
		t.Parallel()

		e, sink := parityEnv(t, nil)
		c := mustCreate(t, e.signedIn(t, "alice@example.com"), map[string]any{"recipient": "bob@partner.test"})
		bob := e.fresh(t)
		if r := verify(bob, c.ID, "bob@partner.test", requestCode(t, bob, sink, c.ID, "bob@partner.test", 1)); r.status != 204 {
			t.Fatal(r.status)
		}
		e.srv.cfg.RestrictedRecipients.EmailCodes = false // operator turned it off
		if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 401 {
			t.Fatalf("%d", r.status)
		}
	})
}

// ---- notifications ----

func TestNotifications(t *testing.T) {
	t.Parallel()

	e, sink := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	bob := e.signedIn(t, "bob@example.com")

	// barrier: a mail that must arrive as message n; everything queued
	// before it has been delivered (one FIFO worker).
	barrier := func(n int) {
		t.Helper()
		c := mustCreate(t, alice, map[string]any{"notify": true, "notifyLabel": "barrier"})
		if r := bob.do("POST", "/api/secrets/"+c.ID+"/open", nil); r.status != 200 {
			t.Fatal(r.status)
		}
		msgs := sink.Wait(n, 5*time.Second)
		if len(msgs) != n || !strings.Contains(msgs[n-1].Text, opaqueID(c.ID)) {
			t.Fatalf("barrier: have %d mails", len(sink.Messages()))
		}
	}

	c := mustCreate(t, alice, map[string]any{"notify": true, "notifyLabel": "Prod DB", "oneTime": false})
	var wg sync.WaitGroup
	for range 8 { // concurrent first views: still one mail
		wg.Add(1)
		go func() {
			defer wg.Done()
			bob.do("POST", "/api/secrets/"+c.ID+"/open", nil)
		}()
	}
	wg.Wait()
	bob.do("POST", "/api/secrets/"+c.ID+"/open", nil)
	barrier(2)
	m := sink.Messages()[0]
	if m.To[0] != "alice@example.com" || !strings.Contains(m.Subject, "viewed") || !strings.Contains(m.Text, "Label: Prod DB") ||
		!strings.Contains(m.Text, "ID: "+opaqueID(c.ID)) || !strings.Contains(m.Text, "One-time: no") {
		t.Fatalf("mail %+v", m)
	}
	for _, bad := range []string{c.ID, *c.ReceiptToken, "/s/", "/receipt", "bob@example.com"} {
		if strings.Contains(string(m.Raw), bad) {
			t.Fatalf("mail contains %q:\n%s", bad, m.Raw)
		}
	}

	// Sender's own view: no mail, and the address is dropped.
	self := mustCreate(t, alice, map[string]any{"notify": true})
	alice.do("POST", "/api/secrets/"+self.ID+"/open", nil)
	barrier(3)
	rec, _ := e.st.Get(context.Background(), store.KindReceipt, receiptID(*self.ReceiptToken))
	if rr, _ := decodeRec[receiptRec](rec); rr.Notify != nil {
		t.Fatal("notification address kept after the first view")
	}

	// Without notify: no mail.
	quiet := mustCreate(t, alice, nil)
	bob.do("POST", "/api/secrets/"+quiet.ID+"/open", nil)
	barrier(4)

	// Request fulfilled: one mail, no request ID.
	var rq struct{ ID, ManageToken string }
	alice.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600, "notify": true}).json(&rq)
	if r := e.fresh(t).do("POST", "/api/requests/"+rq.ID+"/response", map[string]any{"ciphertext": envelope(false, 80), "ephemeralPublicKey": replyKeyMaterial(), "keyVersion": 1}, replyAuth()...); r.status != 201 {
		t.Fatalf("respond: %d %s", r.status, r.body)
	}
	msgs := sink.Wait(5, 5*time.Second)
	if len(msgs) != 5 {
		t.Fatalf("request mail missing: %d", len(msgs))
	}
	m = msgs[4]
	if m.To[0] != "alice@example.com" || !strings.Contains(m.Subject, "answered") || !strings.Contains(m.Text, opaqueID(rq.ID)) ||
		strings.Contains(string(m.Raw), rq.ID) || strings.Contains(string(m.Raw), rq.ManageToken) {
		t.Fatalf("request mail %+v", m)
	}
	barrier(6)
	if len(sink.Messages()) != 6 {
		t.Fatal("extra mails")
	}
	rqRec, _ := e.st.Get(context.Background(), store.KindRequest, rq.ID)
	if r, _ := decodeRec[requestRec](rqRec); r.Notify != nil {
		t.Fatal("request notification address kept")
	}
}

func TestNotificationLinksURL(t *testing.T) {
	t.Parallel()

	e, sink := parityEnv(t, func(c *config.Config) { c.LinksURL = "https://share.example.com/" })
	alice := e.signedIn(t, "alice@example.com")
	c := mustCreate(t, alice, map[string]any{"notify": true})
	e.signedIn(t, "bob@example.com").do("POST", "/api/secrets/"+c.ID+"/open", nil)
	msgs := sink.Wait(1, 5*time.Second)
	if len(msgs) != 1 || !strings.Contains(msgs[0].Text, "\nhttps://share.example.com\n") || strings.Contains(msgs[0].Text, c.ID) {
		t.Fatalf("%+v", msgs)
	}
	var cfg map[string]any
	e.do("GET", "/api/config", nil).json(&cfg)
	if cfg["linksUrl"] != "https://share.example.com" {
		t.Fatalf("linksUrl %v", cfg["linksUrl"])
	}
}

// ---- API tokens and require_for_all ----

type routeCase struct {
	who          string // anon | service | badtoken | user
	method, path string
	body         any
	hdr          []string
	status       int
}

func runRoutes(t *testing.T, e *env, user *env, cases []routeCase) {
	t.Helper()
	for _, rc := range cases {
		c, hdr := e.fresh(t), append([]string(nil), rc.hdr...)
		switch rc.who {
		case "service":
			hdr = append(hdr, bearer()...)
		case "badtoken":
			hdr = append(hdr, "Authorization", "Bearer wrong-wrong-wrong-wrong")
		case "user":
			c = user
		}
		if r := c.do(rc.method, rc.path, rc.body, hdr...); r.status != rc.status {
			t.Errorf("%s %s %s: %d (want %d) %s", rc.who, rc.method, rc.path, r.status, rc.status, r.body)
		}
	}
}

func TestRequireForAllRouteMatrix(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, func(c *config.Config) { c.Auth.RequireForAll = true })
	alice := e.signedIn(t, "alice@example.com")
	plain := mustCreate(t, e.fresh(t), map[string]any{"oneTime": false}, bearer()...)
	restricted := mustCreate(t, alice, map[string]any{"recipient": "bob@example.com", "oneTime": false})
	reqAuth := mustCreate(t, alice, map[string]any{"requireAuth": true, "oneTime": false})
	var rq struct{ ID, ManageToken string }
	alice.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600}).json(&rq)
	rcpt := []string{"X-Receipt-Token", *plain.ReceiptToken}
	newReq := map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600}
	S := "/api/secrets/"

	runRoutes(t, e, alice, []routeCase{
		// exempt
		{"anon", "GET", "/api/config", nil, nil, 200},
		{"anon", "GET", "/api/me", nil, nil, 200},
		{"anon", "GET", "/api/requests/" + rq.ID, nil, replyAuth(), 200},
		{"anon", "GET", "/api/requests/" + rq.ID, nil, nil, 404}, // the reply token authorises, not a sign-in
		{"anon", "POST", S + restricted.ID + "/code", map[string]any{"email": "x@partner.test"}, nil, 202},
		{"anon", "POST", S + restricted.ID + "/code/verify", map[string]any{"email": "x@partner.test", "code": "123456"}, nil, 403},
		{"anon", "PUT", S + plain.ID + "/file", []byte("x"), []string{"X-Upload-Token", "nope"}, 404},
		{"anon", "DELETE", S + plain.ID, nil, []string{"X-Upload-Token", "nope"}, 404}, // with an upload token only
		// anonymous: everything else needs sign-in
		{"anon", "DELETE", S + plain.ID, nil, nil, 401},
		{"anon", "POST", "/api/secrets", secretBody(nil), nil, 401},
		{"anon", "POST", "/api/requests", newReq, nil, 401},
		{"anon", "GET", S + plain.ID, nil, nil, 401},
		{"anon", "POST", S + plain.ID + "/open", nil, nil, 401},
		{"anon", "GET", S + plain.ID + "/file", nil, nil, 401},
		{"anon", "GET", "/api/receipts", nil, rcpt, 401},
		{"anon", "DELETE", "/api/receipts", nil, rcpt, 401},
		{"anon", "GET", "/api/me/secrets", nil, nil, 401},
		{"anon", "GET", "/api/requests/" + rq.ID + "/response", nil, []string{"X-Request-Token", rq.ManageToken}, 401},
		{"anon", "PUT", "/api/requests/" + rq.ID + "/key", map[string]any{"publicKey": requestKey()}, []string{"X-Request-Token", rq.ManageToken}, 401},
		{"anon", "GET", "/api/unknown", nil, nil, 401},
		// a bad token never falls back to anything
		{"badtoken", "GET", "/api/config", nil, nil, 401},
		{"badtoken", "POST", "/api/secrets", secretBody(nil), nil, 401},
		// API token scope
		{"service", "POST", "/api/secrets", secretBody(nil), nil, 201},
		{"service", "POST", "/api/requests", newReq, nil, 201},
		{"service", "GET", S + plain.ID, nil, nil, 200},
		{"service", "POST", S + plain.ID + "/open", nil, nil, 200},
		{"service", "GET", "/api/receipts", nil, rcpt, 200},
		{"service", "POST", S + restricted.ID + "/open", nil, nil, 403},
		{"service", "POST", S + reqAuth.ID + "/open", nil, nil, 401},
		{"service", "GET", "/api/me/secrets", nil, nil, 401},
		{"service", "GET", "/api/me/requests", nil, nil, 401},
		{"service", "DELETE", "/api/me/secrets/" + plain.ID, nil, nil, 401},
		{"service", "GET", "/api/requests/" + rq.ID + "/response", nil, []string{"X-Request-Token", rq.ManageToken}, 401},
		// signed-in users
		{"user", "POST", "/api/secrets", secretBody(nil), nil, 201},
		{"user", "GET", S + plain.ID, nil, nil, 200},
		{"user", "POST", S + plain.ID + "/open", nil, nil, 200},
		{"user", "POST", S + reqAuth.ID + "/open", nil, nil, 200},
		{"user", "GET", "/api/me/secrets", nil, nil, 200},
		{"user", "GET", "/api/requests/" + rq.ID + "/response", nil, []string{"X-Request-Token", rq.ManageToken}, 200},
		{"user", "PUT", "/api/requests/" + rq.ID + "/key", map[string]any{"publicKey": requestKey()}, []string{"X-Request-Token", rq.ManageToken}, 204},
	})

	var cfg map[string]any
	e.do("GET", "/api/config", nil).json(&cfg)
	if a := subMap(t, cfg, "auth"); a["requireForAll"] != true || a["requireForCreate"] != true {
		t.Fatalf("config auth %+v", a)
	}
}

// An anonymous responder may answer a request with a file under
// require_for_all, so it may also take that reply back ("Start over": DELETE
// with the upload token). It used to get 401, and the request stayed
// "fulfilling", refusing any new reply until limits.upload_window passed.
func TestRequireForAllResponderCanStartOver(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, func(c *config.Config) { c.Auth.RequireForAll = true })
	alice := e.signedIn(t, "alice@example.com")
	r := alice.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600})
	if r.status != 201 {
		t.Fatalf("create request: %d %s", r.status, r.body)
	}
	var cr struct{ ID, ManageToken string }
	r.json(&cr)
	anon := e.fresh(t)
	reply := map[string]any{"ciphertext": envelope(false, 80), "ephemeralPublicKey": replyKeyMaterial(), "keyVersion": 1}
	r = anon.do("POST", "/api/requests/"+cr.ID+"/response", map[string]any{"ciphertext": envelope(false, 80),
		"ephemeralPublicKey": replyKeyMaterial(), "keyVersion": 1, "hasFile": true, "fileSize": 100}, replyAuth()...)
	if r.status != 201 {
		t.Fatalf("respond: %d %s", r.status, r.body)
	}
	var rr struct {
		SecretID    string `json:"secretId"`
		UploadToken string `json:"uploadToken"`
	}
	r.json(&rr)
	if d := anon.do("DELETE", "/api/secrets/"+rr.SecretID, nil); d.status != 401 {
		t.Fatalf("delete without an upload token: %d %s", d.status, d.body)
	}
	if d := anon.do("DELETE", "/api/secrets/"+rr.SecretID, nil, "X-Upload-Token", rr.UploadToken); d.status != 204 {
		t.Fatalf("start over: %d %s", d.status, d.body)
	}
	if again := anon.do("POST", "/api/requests/"+cr.ID+"/response", reply, replyAuth()...); again.status != 201 {
		t.Fatalf("new reply after starting over: %d %s", again.status, again.body)
	}
}

func TestRequireForAllGrantAndResponder(t *testing.T) {
	t.Parallel()

	e, sink := parityEnv(t, func(c *config.Config) { c.Auth.RequireForAll = true })
	alice := e.signedIn(t, "alice@example.com")
	a := mustCreate(t, alice, map[string]any{"recipient": "bob@partner.test", "oneTime": false})
	b := mustCreate(t, alice, map[string]any{"oneTime": false})
	bob := e.fresh(t)
	if r := verify(bob, a.ID, "bob@partner.test", requestCode(t, bob, sink, a.ID, "bob@partner.test", 1)); r.status != 204 {
		t.Fatal(r.status)
	}
	if r := bob.do("GET", "/api/secrets/"+a.ID, nil); r.status != 200 {
		t.Fatalf("status with grant: %d", r.status)
	}
	if r := bob.do("POST", "/api/secrets/"+a.ID+"/open", nil); r.status != 200 {
		t.Fatalf("open with grant: %d %s", r.status, r.body)
	}
	if r := bob.do("POST", "/api/secrets/"+b.ID+"/open", nil); r.status != 401 {
		t.Fatalf("grant opened another secret: %d", r.status)
	}
	// Anonymous responders can still answer a request.
	var rq struct{ ID, ManageToken string }
	alice.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600}).json(&rq)
	if r := e.fresh(t).do("POST", "/api/requests/"+rq.ID+"/response", map[string]any{"ciphertext": envelope(false, 80), "ephemeralPublicKey": replyKeyMaterial(), "keyVersion": 1}, replyAuth()...); r.status != 201 {
		t.Fatalf("respond: %d %s", r.status, r.body)
	}
}

func TestAPITokenWithRequireForCreate(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	restricted := mustCreate(t, alice, map[string]any{"recipient": "alice@example.com", "oneTime": false})
	runRoutes(t, e, alice, []routeCase{
		{"anon", "POST", "/api/secrets", secretBody(nil), nil, 401},
		{"service", "POST", "/api/secrets", secretBody(nil), nil, 201},
		{"badtoken", "POST", "/api/secrets", secretBody(nil), nil, 401},
		{"service", "GET", "/api/me", nil, nil, 200},
		{"service", "POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600}, nil, 201},
		{"anon", "GET", "/api/config", []byte(nil), []string{"Authorization", "Basic YTpi"}, 200}, // non-bearer schemes ignored
		{"anon", "GET", "/api/config", nil, []string{"Authorization", "Bearer"}, 401},
		{"anon", "GET", "/api/config", nil, []string{"Authorization", "bearer " + parityToken}, 200},
		{"anon", "GET", "/api/config", nil, []string{"Authorization", "Bearer " + parityToken + "x"}, 401},
		{"anon", "GET", "/api/config", nil, []string{"Authorization", "Bearer " + parityToken[:len(parityToken)-1]}, 401},
	})
	// A bearer token replaces the session: the signed-in recipient's
	// browser sending a token acts as the service.
	if r := alice.do("POST", "/api/secrets/"+restricted.ID+"/open", nil, bearer()...); r.status != 403 {
		t.Fatalf("session used alongside bearer: %d", r.status)
	}
	var me map[string]any
	e.fresh(t).do("GET", "/api/me", nil, bearer()...).json(&me)
	if me["user"] != nil {
		t.Fatalf("service exposed as a user: %+v", me)
	}
	c := mustCreate(t, e.fresh(t), nil, bearer()...)
	created := waitEvents(t, e, 1, ofType(events.SecretCreated, c.ID))
	if created[0].Actor != "service:ci" {
		t.Fatalf("actor %q", created[0].Actor)
	}
	sr := loadSecret(t, e, c.ID)
	rrec, err := e.st.Get(context.Background(), store.KindReceipt, sr.ReceiptID)
	if err != nil {
		t.Fatal(err)
	}
	rr, _ := decodeRec[receiptRec](rrec)
	if by := e.srv.openCreator(string(store.KindReceipt), sr.ReceiptID, rr.CreatedBy); by != "service:ci" || strings.Contains(string(rrec.Data), `"cb"`) {
		t.Fatalf("createdBy %q (raw %s)", by, rrec.Data)
	}
}

// ---- requests: note and key rotation ----

func TestRequestNote(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		max    int
		note   string
		status int
	}{
		{"none", 1000, "", 201},
		{"envelope", 1000, envelope(false, 200), 201},
		{"at cap", 10, envelope(false, 4*10+512), 201},
		{"over cap", 10, envelope(false, 4*10+513), 400},
		{"plaintext", 1000, "please send the db password", 400},
		{"not an envelope", 1000, b64u.EncodeToString([]byte{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}), 400},
		{"notes disabled", 0, envelope(false, 100), 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			e := newEnv(t, func(c *config.Config) { c.Requests.MaxNoteLength = tc.max })
			body := map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600}
			if tc.note != "" {
				body["note"] = tc.note
			}
			r := e.do("POST", "/api/requests", body)
			if r.status != tc.status {
				t.Fatalf("%d %s", r.status, r.body)
			}
			if r.status != 201 {
				return
			}
			var cr struct{ ID string }
			r.json(&cr)
			var pub map[string]any
			e.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...).json(&pub)
			if pub["note"] != tc.note {
				t.Fatalf("note %v", pub["note"])
			}
		})
	}
	var cfg map[string]any
	newEnv(t, nil).do("GET", "/api/config", nil).json(&cfg)
	if subMap(t, cfg, "features")["maxNoteLength"] != float64(1000) {
		t.Fatalf("%+v", cfg["features"])
	}
}

func TestRequestKeyReplace(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	var cr struct{ ID, ManageToken string }
	e.do("POST", "/api/requests", map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600}).json(&cr)
	path := "/api/requests/" + cr.ID + "/key"
	tok := []string{"X-Request-Token", cr.ManageToken}
	key := requestKey()
	for _, tc := range []struct {
		name   string
		body   any
		hdr    []string
		status int
	}{
		{"no token", map[string]any{"publicKey": key}, nil, 404},
		{"wrong token", map[string]any{"publicKey": key}, []string{"X-Request-Token", "nope"}, 404},
		{"bad key", map[string]any{"publicKey": "AAAA"}, tok, 400},
		{"compressed key", map[string]any{"publicKey": b64u.EncodeToString(append([]byte{2}, make([]byte, 32)...))}, tok, 400},
		{"ok", map[string]any{"publicKey": key}, tok, 204},
	} {
		if r := e.do("PUT", path, tc.body, tc.hdr...); r.status != tc.status {
			t.Fatalf("%s: %d %s", tc.name, r.status, r.body)
		}
	}
	var pub map[string]any
	e.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...).json(&pub)
	if pub["publicKey"] != key {
		t.Fatal("key not replaced")
	}
	if !e.audit.has(events.RequestKeyReplaced) {
		t.Fatal("no request.key_replaced event")
	}
	if pub["keyVersion"] != float64(2) {
		t.Fatalf("keyVersion after replace = %v", pub["keyVersion"])
	}
	if r := e.do("POST", "/api/requests/"+cr.ID+"/response", map[string]any{"ciphertext": envelope(false, 80), "ephemeralPublicKey": replyKeyMaterial(), "keyVersion": 2}, replyAuth()...); r.status != 201 {
		t.Fatalf("respond to the new key: %d %s", r.status, r.body)
	}
	if r := e.do("PUT", path, map[string]any{"publicKey": requestKey()}, tok...); r.status != 409 {
		t.Fatalf("replace after fulfilment: %d", r.status)
	}
	e2 := newEnv(t, func(c *config.Config) { c.ReadOnly = true })
	if r := e2.do("PUT", path, map[string]any{"publicKey": key}, tok...); r.status != 403 {
		t.Fatalf("read-only: %d", r.status)
	}
}

func TestRequestNotifyValidation(t *testing.T) {
	t.Parallel()

	body := map[string]any{"publicKey": requestKey(), "replyVerifier": replyVerifier(), "expiresIn": 86400, "responseExpiresIn": 3600, "notify": true}
	if r := newEnv(t, nil).do("POST", "/api/requests", body); r.status != 400 {
		t.Fatalf("notify without smtp: %d", r.status)
	}
	e, _ := parityEnv(t, nil)
	if r := e.fresh(t).do("POST", "/api/requests", body, bearer()...); r.status != 400 {
		t.Fatalf("notify by service: %d", r.status)
	}
	if r := e.signedIn(t, "alice@example.com").do("POST", "/api/requests", body); r.status != 201 {
		t.Fatalf("notify by user: %d %s", r.status, r.body)
	}
}

// ---- /api/config, logout redirect ----

func TestConfigParityFields(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, func(c *config.Config) {
		c.Policy.ForceOneTime, c.Policy.ForceGeneratedKey, c.Policy.DisableOneClickLink = true, true, true
		c.Policy.ForceExpiry = config.Duration(24 * time.Hour)
		c.UI.HelpPage, c.UI.HideAppName, c.UI.PrivacyNoticeURL = false, true, "https://example.com/privacy"
		c.UI.PasswordGenerator = false
	})
	var cfg struct {
		LinksURL *string `json:"linksUrl"`
		Policy   map[string]any
		UI       map[string]any
		Features map[string]any
		Auth     map[string]any
	}
	e.do("GET", "/api/config", nil).json(&cfg)
	p, u, f := cfg.Policy, cfg.UI, cfg.Features
	if p["forceExpiry"] != float64(86400) || p["minExpiry"] != float64(60) || p["forceOneTime"] != true || p["defaultOneTime"] != true ||
		p["forceGeneratedKey"] != true || p["disableOneClickLink"] != true || p["defaultReadReceipt"] != true {
		t.Fatalf("policy %+v", p)
	}
	if u["helpPage"] != false || u["hideAppName"] != true || u["privacyNoticeUrl"] != "https://example.com/privacy" || u["imprintUrl"] != nil ||
		u["themeSwitcher"] != true || u["languageSwitcher"] != true || u["passwordGenerator"] != false {
		t.Fatalf("ui %+v", u)
	}
	if f["restrictedRecipients"] != true || f["emailCodes"] != true || f["notifications"] != true {
		t.Fatalf("features %+v", f)
	}
	if cfg.LinksURL == nil || *cfg.LinksURL != e.ts.URL || cfg.Auth["logoutRedirect"] != false { // public_url (required by auth.mock)
		t.Fatalf("linksUrl %v auth %+v", cfg.LinksURL, cfg.Auth)
	}
	var plain map[string]any
	newEnv(t, nil).do("GET", "/api/config", nil).json(&plain)
	if pf := subMap(t, plain, "features"); pf["restrictedRecipients"] != false || pf["notifications"] != false {
		t.Fatalf("defaults %+v", pf)
	}
	if subMap(t, plain, "policy")["forceExpiry"] != nil {
		t.Fatal("forceExpiry should be null")
	}
	if subMap(t, plain, "ui")["passwordGenerator"] != true {
		t.Fatal("the password generator is on by default")
	}
}

func TestLogoutRedirect(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.Addr, c.Auth.Enabled, c.Auth.Mock, c.Auth.LogoutRedirect = "127.0.0.1:0", true, true, true
		c.Auth.AllowedDomains = []string{"example.com"}
	})
	if err := e.srv.Auth().CheckLogoutEndpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	alice := e.signedIn(t, "alice@example.com")
	r := alice.do("POST", "/auth/logout", nil)
	var out struct{ Redirect string }
	r.json(&out)
	u, err := url.Parse(out.Redirect)
	if r.status != 200 || err != nil || u.Path != "/mock-oidc/logout" || u.Query().Get("post_logout_redirect_uri") != e.ts.URL+"/" ||
		u.Query().Get("client_id") == "" || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("logout: %d %s", r.status, r.body)
	}
	if sessionCookie(alice) != nil {
		t.Fatal("session cookie not cleared")
	}
	noFollow := &http.Client{Transport: testTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res := fetch(t, noFollow, newRequest(t, "GET", out.Redirect, nil))
	if res.status != 302 || res.header.Get("Location") != e.ts.URL+"/" {
		t.Fatalf("idp logout: %d %s", res.status, res.header.Get("Location"))
	}
	q := u.Query()
	q.Set("post_logout_redirect_uri", "https://evil.test/")
	u.RawQuery = q.Encode()
	if res = fetch(t, noFollow, newRequest(t, "GET", u.String(), nil)); res.status != 400 {
		t.Fatalf("foreign post_logout_redirect_uri: %d", res.status)
	}
	// Plain form post (no fetch header, same origin): 303 to the IdP.
	req := newRequest(t, "POST", e.ts.URL+"/auth/logout", nil)
	req.Header.Set("Origin", e.ts.URL)
	if res = fetch(t, noFollow, req); res.status != 303 || !strings.Contains(res.header.Get("Location"), "/mock-oidc/logout?") {
		t.Fatalf("form logout: %d %s", res.status, res.header.Get("Location"))
	}
	var cfg map[string]any
	e.do("GET", "/api/config", nil).json(&cfg)
	if subMap(t, cfg, "auth")["logoutRedirect"] != true {
		t.Fatal("config logoutRedirect")
	}

	// Without logout_redirect: home page.
	plain := mockEnv(t)
	r = plain.signedIn(t, "alice@example.com").do("POST", "/auth/logout", nil)
	r.json(&out)
	if out.Redirect != "/" {
		t.Fatalf("plain logout %q", out.Redirect)
	}
}
