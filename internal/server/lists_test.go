package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/metrics"
	"github.com/HBTGmbH/hush/internal/store"
)

// L7: dashboard lists are capped at 500, newest first, with truncated: true.
func TestDashboardListsAreCapped(t *testing.T) {
	t.Parallel()

	e, _ := parityEnv(t, nil)
	alice := e.signedIn(t, "alice@example.com")
	owner := loadSecret(t, e, mustCreate(t, alice, nil).ID).OwnerID
	ctx := context.Background()
	now := time.Now()
	for i := range 520 {
		exp := now.Add(time.Hour + time.Duration(i)*time.Second)
		rr := receiptRec{SecretID: fmt.Sprintf("s%07d-xxxxxxxx", i), OwnerID: owner, CreatedAt: now, SecretExpiresAt: exp, Status: statusPending}
		if err := e.st.Create(ctx, store.Record{Kind: store.KindReceipt, ID: fmt.Sprintf("r%07d", i), Data: encodeRec(rr), ExpiresAt: exp, Owner: owner}); err != nil {
			t.Fatal(err)
		}
		rq := requestRec{OwnerID: owner, CreatedAt: now, ExpiresAt: exp, Status: reqOpen}
		if err := e.st.Create(ctx, store.Record{Kind: store.KindRequest, ID: fmt.Sprintf("q%07d-xxxxxxxx", i), Data: encodeRec(rq), ExpiresAt: exp, Owner: owner}); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"/api/me/secrets", "/api/me/requests"} {
		var out struct {
			Items     []map[string]any `json:"items"`
			Truncated bool             `json:"truncated"`
		}
		alice.do("GET", p, nil).json(&out)
		if len(out.Items) != maxListItems || !out.Truncated {
			t.Fatalf("%s: %d items, truncated=%v", p, len(out.Items), out.Truncated)
		}
		if first, _ := out.Items[0]["expiresAt"].(string); first == "" && p == "/api/me/requests" {
			t.Fatalf("%s: no expiresAt", p)
		}
	}
	var small struct {
		Truncated bool `json:"truncated"`
	}
	e.signedIn(t, "bob@example.com").do("GET", "/api/me/secrets", nil).json(&small)
	if small.Truncated {
		t.Fatal("short list marked truncated")
	}
}

// Metrics: random HTTP method tokens don't create new series (review3 probe).
func TestMetricsMethodCardinalityEndToEnd(t *testing.T) {
	t.Parallel()

	m := metrics.New()
	cfg := config.Default()
	cfg.Database.Driver, cfg.Files.Enabled, cfg.Metrics.Enabled = "memory", false, true
	srv, err := New(Options{Config: cfg, Store: store.NewMemory(), Metrics: m, BaseURL: "http://x"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	for i := range 50 {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(c, "M%08d /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", i)
		if res, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
		}
		_ = c.Close()
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if n := strings.Count(w.Body.String(), "hush_http_requests_total{"); n > 2 {
		t.Fatalf("%d request series after 50 random methods", n)
	}
}

// L10: every endpoint that validates ML-KEM/P-256 keys is charged against
// the per-IP limiter up front (validation costs CPU).
func TestKeyValidationOnlyOnRateLimitedRoutes(t *testing.T) {
	t.Parallel()

	for _, rt := range [][2]string{
		{"POST", "/api/requests"},
		{"POST", "/api/requests/AAAAAAAAAAAAAAAAAAAAAA/response"},
		{"PUT", "/api/requests/AAAAAAAAAAAAAAAAAAAAAA/key"},
	} {
		if !rateLimited(httptest.NewRequestWithContext(t.Context(), rt[0], rt[1], nil)) {
			t.Errorf("%s %s is not rate limited", rt[0], rt[1])
		}
	}
}
