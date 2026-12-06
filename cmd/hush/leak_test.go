package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

var b64u = base64.RawURLEncoding

func randEnvelope(size int) string {
	b := make([]byte, size)
	_, _ = rand.Read(b)
	b[0], b[1] = 1, 0
	return b64u.EncodeToString(b)
}

// L8 end to end: through the real server (audit file, webhook, slog,
// /metrics), raw secret/request IDs and tokens never appear in any
// operator-visible output; only fingerprints do.
func TestNoRawIDsInOperatorOutputs(t *testing.T) {
	// Not parallel: replaces the global slog default to check every package's log output.
	logs := captureLogs(t)
	var hookMu sync.Mutex
	var hookBodies bytes.Buffer
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hookMu.Lock()
		hookBodies.Write(b)
		hookBodies.WriteByte('\n')
		hookMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()

	cfg := testConfig(t, 5*time.Second, 0, 0)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	cfg.Audit = config.Audit{Enabled: true, Output: auditPath, LogIP: false}
	cfg.Metrics = config.Metrics{Enabled: true}
	cfg.Webhooks = []config.Webhook{{URL: hook.URL, Secret: "0123456789abcdef0123"}}
	cfg.RateLimit.Enabled = false
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := startRun(t, cfg, testOpts())
	base := "http://" + r.addr
	var raw []string // every raw identifier and token handed out

	do := func(method, path string, body any, hdr ...string) (int, []byte) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, base+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Hush-Client", "1")
		if body != nil {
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

	// Secret: create, status, open (burns), revoke a second one.
	var s1, s2 struct {
		ID           string `json:"id"`
		ReceiptToken string `json:"receiptToken"`
	}
	for _, s := range []*struct {
		ID           string `json:"id"`
		ReceiptToken string `json:"receiptToken"`
	}{&s1, &s2} {
		code, b := do("POST", "/api/secrets", map[string]any{"ciphertext": randEnvelope(64), "expiresIn": 3600, "oneTime": true})
		if code != 201 {
			t.Fatalf("create: %d %s", code, b)
		}
		_ = json.Unmarshal(b, s)
		raw = append(raw, s.ID, s.ReceiptToken)
	}
	if code, b := do("POST", "/api/secrets/"+s1.ID+"/open", nil); code != 200 {
		t.Fatalf("open: %d %s", code, b)
	}
	do("POST", "/api/secrets/"+s1.ID+"/open", nil) // 404 after burn
	if code, _ := do("DELETE", "/api/receipts", nil, "X-Receipt-Token", s2.ReceiptToken); code != 204 {
		t.Fatalf("revoke: %d", code)
	}

	// Request: create, respond, read the response, delete.
	k, err := hushcrypto.GenerateRequestKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	replyToken, err := hushcrypto.ReplyToken(hushcrypto.NewLinkKey())
	if err != nil {
		t.Fatal(err)
	}
	replyAuth := []string{"X-Reply-Token", b64u.EncodeToString(replyToken)}
	code, b := do("POST", "/api/requests", map[string]any{"publicKey": b64u.EncodeToString(k.PublicKey()), "expiresIn": 3600, "responseExpiresIn": 3600,
		"replyVerifier": b64u.EncodeToString(hushcrypto.ReplyVerifier(replyToken))})
	if code != 201 {
		t.Fatalf("request: %d %s", code, b)
	}
	var rq struct {
		ID          string `json:"id"`
		ManageToken string `json:"manageToken"`
	}
	_ = json.Unmarshal(b, &rq)
	raw = append(raw, rq.ID, rq.ManageToken, replyAuth[1])
	do("GET", "/api/requests/"+rq.ID, nil, replyAuth...)
	do("GET", "/api/requests/"+rq.ID, nil, "X-Reply-Token", "a-wrong-reply-token-xyz") // refused: logged as an unknown request
	raw = append(raw, "a-wrong-reply-token-xyz")
	_, mat, err := hushcrypto.CreateResponseKey(nil, "test", k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if code, b := do("POST", "/api/requests/"+rq.ID+"/response", map[string]any{"ciphertext": randEnvelope(64), "ephemeralPublicKey": b64u.EncodeToString(mat), "keyVersion": 1}, replyAuth...); code != 201 {
		t.Fatalf("respond: %d %s", code, b)
	}
	if code, b := do("GET", "/api/requests/"+rq.ID+"/response", nil, "X-Request-Token", rq.ManageToken); code != 200 {
		t.Fatalf("get response: %d %s", code, b)
	}
	do("DELETE", "/api/requests/"+rq.ID, nil, "X-Request-Token", rq.ManageToken)
	// Unknown but well-formed IDs and bad tokens are logged too.
	ghost := "GhostGhostGhostGhost42"
	raw = append(raw, ghost, "not-a-real-token-xyz")
	do("POST", "/api/secrets/"+ghost+"/open", nil)
	do("DELETE", "/api/receipts", nil, "X-Receipt-Token", "not-a-real-token-xyz")

	_, metrics := do("GET", "/metrics", nil)
	r.signal()
	if code := r.wait(t, 10*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
	auditLog, err := os.ReadFile(auditPath) //nolint:gosec // G304: the test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	hookMu.Lock()
	hooks := hookBodies.String()
	hookMu.Unlock()
	if !strings.Contains(string(auditLog), "secret.") || !strings.Contains(hooks, "secret.") {
		t.Fatalf("expected audit and webhook output:\naudit=%s\nhooks=%s", auditLog, hooks)
	}
	outputs := map[string]string{"audit": string(auditLog), "webhooks": hooks, "slog": logs.String(), "metrics": string(metrics)}
	for name, out := range outputs {
		for _, id := range raw {
			if id == "" {
				t.Fatal("empty identifier")
			}
			if strings.Contains(out, id) {
				t.Errorf("%s contains raw identifier %q", name, id)
			}
		}
	}
}
