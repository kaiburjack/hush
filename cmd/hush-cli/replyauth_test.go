package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

// apiCall sends one JSON API call straight to the server (no CLI code).
func apiCall(t *testing.T, base, method, path string, body any, hdr ...string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		if b, ok := body.([]byte); ok {
			rd = bytes.NewReader(b)
		} else {
			rd = bytes.NewReader(mustJSON(t, body))
		}
	}
	req, err := http.NewRequestWithContext(context.Background(), method, base+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Hush-Client", "1")
	if _, raw := body.([]byte); raw {
		req.Header.Set("Content-Type", "application/octet-stream")
	} else if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

// Regression (forged reply, from the review): someone who learned only a
// request's ID (a proxy log, a Referer) used to read its public key, answer
// first, and have the requester accept the forgery while the real responder
// got 409. Without the link's label key there is no reply token now: the
// server treats the request as unknown, and the real reply still goes through.
func TestForgedReplyWithOnlyTheIDFailsAtTheServer(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link, keyPath := h.mustCreateRequest("send me the DB password")
	id := strings.TrimPrefix(strings.SplitN(link, "#", 2)[0], h.ts.URL+"/r/")

	// The attacker reads the request: 404, as for an ID that doesn't exist.
	code, body := apiCall(t, h.ts.URL, http.MethodGet, "/api/requests/"+id, nil)
	unknownCode, unknownBody := apiCall(t, h.ts.URL, http.MethodGet, "/api/requests/AAAAAAAAAAAAAAAAAAAAAA", nil)
	if code != http.StatusNotFound || code != unknownCode || !bytes.Equal(body, unknownBody) {
		t.Fatalf("attacker GET: %d %s (unknown request: %d %s)", code, body, unknownCode, unknownBody)
	}
	// With the public key from elsewhere (the attacker's guess at the key
	// file, say), and a guessed token, the reply is refused all the same.
	pub := loadRec(t, keyPath).pub
	lk, material, err := hushcrypto.CreateResponseKey(nil, id, pub)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := hushcrypto.TextPayload{Text: "attacker-chosen password"}.Marshal()
	env, _, _ := hushcrypto.SealEnvelope(p, lk, "")
	forged := map[string]any{"ciphertext": hushcrypto.B64.EncodeToString(env), "ephemeralPublicKey": hushcrypto.B64.EncodeToString(material), "keyVersion": 1}
	guess, _ := hushcrypto.ReplyToken(hushcrypto.NewLinkKey())
	for _, hdr := range [][]string{nil, {"X-Reply-Token", hushcrypto.B64.EncodeToString(guess)}} {
		if code, body := apiCall(t, h.ts.URL, http.MethodPost, "/api/requests/"+id+"/response", forged, hdr...); code != http.StatusNotFound {
			t.Fatalf("forged reply %v: %d %s", hdr, code, body)
		}
	}
	// Nothing arrived, and the real responder is not locked out.
	expectCode(t, h.request("", nil, "fetch", "--key", keyPath), exitPending, "no reply yet")
	if r := h.respond(link, "the real answer"); r.code != 0 {
		t.Fatalf("genuine responder: %+v", r)
	}
	if r := h.request("", nil, "fetch", "--key", keyPath); r.code != 0 || r.stdout != "the real answer" {
		t.Fatalf("fetch: %+v", r)
	}
}

// Defence in depth: a reply that reaches the requester without a valid MAC
// under the link's label key (a server that skipped the token check, or one
// that swaps in a secret of its own) is refused: nothing is printed or saved.
func TestFetchRefusesUnverifiableReplies(t *testing.T) {
	t.Parallel()

	var forged atomic.Value // map[string]any: the reply status the "server" reports
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if f, ok := forged.Load().(map[string]any); ok && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/response") {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(f)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	_, keyPath := h.mustCreateRequest("forge me")
	rec := loadRec(t, keyPath)
	otherKey := hushcrypto.NewLinkKey()

	// plant stores a reply made without the link's label key as an ordinary
	// one-time secret and has the "server" report it as the request's reply.
	plant := func(t *testing.T, mac func(material []byte) string, file []byte) {
		t.Helper()
		k, material, err := hushcrypto.CreateResponseKey(nil, rec.ID, rec.pub)
		if err != nil {
			t.Fatal(err)
		}
		var p []byte
		var meta hushcrypto.FilePayload
		if file == nil {
			p, err = hushcrypto.TextPayload{Text: "attacker-chosen password", ReplyMAC: mac(material)}.Marshal()
		} else {
			meta = hushcrypto.FilePayload{Name: "invoice.pdf", Mime: "application/pdf", Size: int64(len(file)), ChunkSize: hushcrypto.DefaultChunkSize,
				Nonce: hushcrypto.NewFileNonce(), ReplyMAC: mac(material)}
			p, err = meta.Marshal()
		}
		if err != nil {
			t.Fatal(err)
		}
		envlp, keys, err := hushcrypto.SealEnvelope(p, k, "")
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"ciphertext": hushcrypto.B64.EncodeToString(envlp), "expiresIn": 3600, "oneTime": true}
		var stream bytes.Buffer
		if file != nil {
			if err := hushcrypto.EncryptStream(&stream, bytes.NewReader(file), meta.Size, keys.File, meta.Nonce, meta.ChunkSize); err != nil {
				t.Fatal(err)
			}
			body["hasFile"], body["fileSize"] = true, stream.Len()
		}
		code, b := apiCall(t, h.ts.URL, http.MethodPost, "/api/secrets", body)
		if code != http.StatusCreated {
			t.Fatalf("plant: %d %s", code, b)
		}
		var s struct {
			ID          string  `json:"id"`
			UploadToken *string `json:"uploadToken"`
		}
		_ = json.Unmarshal(b, &s)
		if file != nil {
			if code, b := apiCall(t, h.ts.URL, http.MethodPut, "/api/secrets/"+s.ID+"/file", stream.Bytes(), "X-Upload-Token", *s.UploadToken); code != http.StatusNoContent {
				t.Fatalf("plant upload: %d %s", code, b)
			}
		}
		forged.Store(map[string]any{"status": "fulfilled", "secretId": s.ID, "ephemeralPublicKey": hushcrypto.B64.EncodeToString(material),
			"fulfilledAt": "2026-01-01T00:00:00Z"})
	}
	macUnder := func(key []byte, id string) func([]byte) string {
		return func(m []byte) string {
			b, err := hushcrypto.ReplyMAC(key, id, m)
			if err != nil {
				t.Fatal(err)
			}
			return hushcrypto.B64.EncodeToString(b)
		}
	}
	for name, c := range map[string]struct {
		mac  func([]byte) string
		file []byte
	}{
		"no MAC":                    {func([]byte) string { return "" }, nil},
		"MAC under another key":     {macUnder(otherKey, rec.ID), nil},
		"MAC for another request":   {macUnder(rec.labelKey, "AnotherRequest1"), nil},
		"MAC for other material":    {func([]byte) string { return macUnder(rec.labelKey, rec.ID)(bytes.Repeat([]byte{2}, 1154)) }, nil},
		"malformed MAC":             {func([]byte) string { return "not-a-mac" }, nil},
		"file reply without a MAC":  {func([]byte) string { return "" }, []byte("%PDF-1.7 forged")},
		"file reply, wrong key MAC": {macUnder(otherKey, rec.ID), []byte("%PDF-1.7 forged")},
	} {
		plant(t, c.mac, c.file)
		out := t.TempDir()
		r := h.run("", nil, "request", "fetch", "--url", h.ts.URL, "--key", keyPath, "-o", filepath.Join(out, "reply"))
		if r.code != exitCrypto || !strings.Contains(r.stderr, "can't be verified") || strings.Contains(r.stdout, "attacker") {
			t.Fatalf("%s: %+v", name, r)
		}
		if entries, _ := os.ReadDir(out); len(entries) != 0 {
			t.Fatalf("%s: something was saved: %v", name, entries)
		}
	}
	// The same planted reply with a MAC under the right key opens: the check
	// is what refused the others.
	plant(t, macUnder(rec.labelKey, rec.ID), nil)
	if r := h.request("", nil, "fetch", "--key", keyPath); r.code != 0 || r.stdout != "attacker-chosen password" {
		t.Fatalf("valid MAC: %+v", r)
	}
}
