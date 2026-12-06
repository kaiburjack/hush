package server

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
)

// The responder's routes need the reply token (DESIGN §1.4 "Reply
// authorisation"): without it, or with a wrong one, a request is exactly as
// unknown as one that doesn't exist, so its ID alone (from a log, a Referer)
// gives nothing away and allows no reply.
func TestReplyTokenGuardsResponderRoutes(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	other := createRequest(t, e)
	good := replyAuth()[1]
	path, missing := "/api/requests/"+cr.ID, "/api/requests/AAAAAAAAAAAAAAAAAAAAAA"
	reply := func() map[string]any {
		return map[string]any{"ciphertext": envelope(false, 64), "ephemeralPublicKey": replyKeyMaterial(), "keyVersion": 1}
	}
	// What a request that doesn't exist answers: every refusal must match it byte for byte.
	notFoundGet := e.do("GET", missing, nil, replyAuth()...)
	notFoundPost := e.do("POST", missing+"/response", reply(), replyAuth()...)
	if notFoundGet.status != 404 || notFoundPost.status != 404 {
		t.Fatalf("unknown request: %d %d", notFoundGet.status, notFoundPost.status)
	}
	flipped := []byte(good)
	flipped[len(flipped)-2] ^= 'A' ^ 'B'
	for name, hdr := range map[string][]string{
		"no token":          nil,
		"empty token":       {"X-Reply-Token", ""},
		"wrong token":       {"X-Reply-Token", b64u.EncodeToString(bytes.Repeat([]byte{7}, replyTokenSize))},
		"one character off": {"X-Reply-Token", string(flipped)},
		"the verifier":      {"X-Reply-Token", replyVerifier()},
		"the manage token":  {"X-Reply-Token", cr.ManageToken},
		"manage token only": {"X-Request-Token", cr.ManageToken},
		"padded token":      {"X-Reply-Token", good + "="},
		"short token":       {"X-Reply-Token", good[:42]},
		"token with a dot":  {"X-Reply-Token", good[:42] + "."},
	} {
		g := e.do("GET", path, nil, hdr...)
		p := e.do("POST", path+"/response", reply(), hdr...)
		if g.status != 404 || !bytes.Equal(g.body, notFoundGet.body) || p.status != 404 || !bytes.Equal(p.body, notFoundPost.body) {
			t.Errorf("%s: GET %d %s, POST %d %s", name, g.status, g.body, p.status, p.body)
		}
	}
	// The token belongs to its request: another request's (here: another
	// verifier) is wrong too.
	if r := e.do("GET", "/api/requests/"+other.ID, nil, "X-Reply-Token", b64u.EncodeToString(bytes.Repeat([]byte{9}, 32))); r.status != 404 {
		t.Fatalf("token of another request: %d", r.status)
	}
	// Never from the URL.
	if r := e.do("GET", path+"?replyToken="+good, nil); r.status != 404 {
		t.Fatalf("token in the query: %d", r.status)
	}
	// The right token reads the request and replies; nothing above used it up.
	if r := e.do("GET", path, nil, replyAuth()...); r.status != 200 || !strings.Contains(string(r.body), `"status":"open"`) {
		t.Fatalf("with the token: %d %s", r.status, r.body)
	}
	if r := respond(e, cr.ID); r.status != 201 {
		t.Fatalf("reply with the token: %d %s", r.status, r.body)
	}
	// Answered: only the token holder learns that (409); everyone else still gets 404.
	if r := e.do("POST", path+"/response", reply()); r.status != 404 || !bytes.Equal(r.body, notFoundPost.body) {
		t.Fatalf("answered, no token: %d %s", r.status, r.body)
	}
	if r := respond(e, cr.ID); r.status != 409 {
		t.Fatalf("answered, with the token: %d %s", r.status, r.body)
	}
	if r := e.do("GET", path, nil); r.status != 404 {
		t.Fatalf("answered, GET without token: %d", r.status)
	}
	// The requester's own routes keep using the manage token, not the reply token.
	if r := e.do("GET", path+"/response", nil, replyAuth()...); r.status != 404 {
		t.Fatalf("reply token on the requester's route: %d", r.status)
	}
	if r := e.do("DELETE", path, nil, replyAuth()...); r.status != 404 {
		t.Fatalf("reply token cancels: %d", r.status)
	}
}

// The reply's file upload is authorised by its upload token, which only the
// POST that carried the reply token returns; the reply token alone uploads
// nothing.
func TestReplyFileUploadNeedsUploadToken(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	data := bytes.Repeat([]byte("x"), 100)
	rr := respondWithFile(t, e, cr.ID, len(data))
	if u := e.do("PUT", "/api/secrets/"+rr.SecretID+"/file", data, replyAuth()...); u.status != 404 {
		t.Fatalf("upload with the reply token only: %d", u.status)
	}
	if u := e.do("PUT", "/api/secrets/"+rr.SecretID+"/file", data, "X-Upload-Token", *rr.UploadToken); u.status != 204 {
		t.Fatalf("upload: %d %s", u.status, u.body)
	}
}

// require_for_all keeps the responder's routes open to anonymous callers:
// the reply token is their authorisation. Without it they get 404, not 401.
func TestReplyTokenUnderRequireForAll(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, func(c *config.Config) { c.Auth.RequireForAll = true })
	alice := e.signedIn(t, "alice@example.com")
	cr := createRequest(t, alice)
	anon := e.fresh(t)
	if r := anon.do("GET", "/api/requests/"+cr.ID, nil); r.status != 404 {
		t.Fatalf("anonymous without token: %d", r.status)
	}
	if r := anon.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...); r.status != 200 {
		t.Fatalf("anonymous with token: %d %s", r.status, r.body)
	}
	if r := respond(anon, cr.ID); r.status != 201 {
		t.Fatalf("anonymous reply: %d %s", r.status, r.body)
	}
}

func TestReplyTokenMatches(t *testing.T) {
	t.Parallel()

	tok := bytes.Repeat([]byte{0x5a}, replyTokenSize)
	h := sha256.Sum256(tok)
	if !replyTokenMatches(b64u.EncodeToString(tok), h[:]) {
		t.Fatal("the right token is refused")
	}
	// Every single changed byte fails, as do wrong sizes and a missing verifier.
	for i := range tok {
		bad := bytes.Clone(tok)
		bad[i] ^= 1
		if replyTokenMatches(b64u.EncodeToString(bad), h[:]) {
			t.Fatalf("byte %d flipped: accepted", i)
		}
	}
	for name, c := range map[string]struct {
		hdr      string
		verifier []byte
	}{
		"empty":            {"", h[:]},
		"31 bytes":         {b64u.EncodeToString(tok[:31]), h[:]},
		"33 bytes":         {b64u.EncodeToString(append(bytes.Clone(tok), 0)), h[:]},
		"std base64":       {"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=", h[:]},
		"no verifier":      {b64u.EncodeToString(tok), nil},
		"short verifier":   {b64u.EncodeToString(tok), h[:16]},
		"verifier = token": {b64u.EncodeToString(tok), tok},
	} {
		if replyTokenMatches(c.hdr, c.verifier) {
			t.Errorf("%s: accepted", name)
		}
	}
}
