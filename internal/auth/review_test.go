package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

// review6 M7: a failed server-side revocation on logout was swallowed. The
// fetch logout now answers {"redirect", "revoked": false} plus the
// X-Hush-Revocation: failed header, and the revocation runs detached from
// the client's context.
func TestLogoutReportsRevocationFailure(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	logout := func() (int, http.Header, map[string]any) {
		t.Helper()
		req := newRequest(t, "POST", h.ts.URL+"/auth/logout", nil)
		req.Header.Set("X-Hush-Client", "1")
		res, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var body map[string]any
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, res.Header, body
	}
	h.login("a@example.com")
	code, hdr, body := logout()
	if code != 200 || body["revoked"] != true || body["redirect"] != "/" || hdr.Get("X-Hush-Revocation") != "" {
		t.Fatalf("normal logout: %d %v %q", code, body, hdr.Get("X-Hush-Revocation"))
	}
	h.login("a@example.com")
	h.rev.mu.Lock()
	h.rev.failErr = errors.New("store unavailable")
	h.rev.mu.Unlock()
	code, hdr, body = logout()
	if code != 200 || body["revoked"] != false || hdr.Get("X-Hush-Revocation") != "failed" {
		t.Fatalf("failed revocation: %d %v %q", code, body, hdr.Get("X-Hush-Revocation"))
	}
	h.rev.mu.Lock()
	ctxErr := h.rev.ctxErr
	h.rev.mu.Unlock()
	if ctxErr != nil {
		t.Fatalf("revocation ran with a cancellable context: %v", ctxErr)
	}
}

// review5 L7: the IdP error is logged under provider_error at Debug only
// (attacker-triggerable), never as a Warn with the generic "error" key.
func TestProviderErrorLoggedAtDebug(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	var level slog.LevelVar // info, then debug below
	h := newHarnessLog(t, nil, slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: &level})))
	h.authorize("/")
	get(t, h.client, h.ts.URL+"/auth/callback?error=ERRMARK&error_description=DESCMARK")
	if strings.Contains(buf.String(), "ERRMARK") {
		t.Fatalf("provider error logged above debug: %s", buf.String())
	}
	buf.Reset()
	level.Set(slog.LevelDebug)
	h.authorize("/")
	get(t, h.client, h.ts.URL+"/auth/callback?error=ERRMARK")
	if !strings.Contains(buf.String(), "provider_error=ERRMARK") || strings.Contains(buf.String(), " error=ERRMARK") {
		t.Fatalf("debug line: %s", buf.String())
	}
}
