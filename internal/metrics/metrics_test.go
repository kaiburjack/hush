package metrics

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"github.com/HBTGmbH/hush/internal/events"
)

func TestCountersFollowEvents(t *testing.T) {
	t.Parallel()

	m := New()
	ctx := context.Background()
	m.Handle(ctx, events.Event{Type: events.SecretCreated})
	m.Handle(ctx, events.Event{Type: events.SecretDeleted, Details: map[string]any{"reason": events.ReasonBurned}})
	m.Handle(ctx, events.Event{Type: events.SecretDeleted, Details: map[string]any{"reason": events.ReasonBurned}})
	m.Handle(ctx, events.Event{Type: events.SecretDeleted, Details: map[string]any{"reason": 42}}) // non-string reason
	if v := testutil.ToFloat64(m.events.WithLabelValues("secret.created", "")); v != 1 {
		t.Errorf("created = %v", v)
	}
	if v := testutil.ToFloat64(m.events.WithLabelValues("secret.deleted", "burned")); v != 2 {
		t.Errorf("burned = %v", v)
	}
	if v := testutil.ToFloat64(m.events.WithLabelValues("secret.deleted", "")); v != 1 {
		t.Errorf("non-string reason bucket = %v", v)
	}
	m.ObserveHTTP("POST /api/secrets", "POST", 201, 0.01)
	m.ObserveHTTP("POST /api/secrets", "POST", 201, 0.02)
	if v := testutil.ToFloat64(m.requests.WithLabelValues("POST /api/secrets", "POST", "201")); v != 2 {
		t.Errorf("requests = %v", v)
	}
	m.WebhookOutcome("secret.viewed", "delivered")
	m.WebhookOutcome("secret.viewed", "failed")
	m.WebhookOutcome("secret.viewed", "failed")
	m.WebhookOutcome("secret.created", "dropped")
	if testutil.ToFloat64(m.webhooks.WithLabelValues("secret.viewed", "delivered")) != 1 ||
		testutil.ToFloat64(m.webhooks.WithLabelValues("secret.viewed", "failed")) != 2 ||
		testutil.ToFloat64(m.webhooks.WithLabelValues("secret.created", "dropped")) != 1 {
		t.Error("webhook outcomes")
	}
	m.EmailResult("secret.viewed", "sent")
	m.EmailResult("recipient.code", "failed")
	if testutil.ToFloat64(m.emails.WithLabelValues("secret.viewed", "sent")) != 1 ||
		testutil.ToFloat64(m.emails.WithLabelValues("recipient.code", "failed")) != 1 {
		t.Error("email outcomes")
	}
	m.FileBytes(100)
	m.FileBytes(23)
	if v := testutil.ToFloat64(m.fileBytes); v != 123 {
		t.Errorf("file bytes = %v", v)
	}
}

func TestScrapeParsesAndHasNoIDs(t *testing.T) {
	t.Parallel()

	m := New()
	m.Handle(context.Background(), events.Event{Type: events.SecretViewed, SecretID: "SECRET-ID-123", Actor: "a@b.c"})
	m.ObserveHTTP("GET /api/secrets/{id}", "GET", 200, 0.001)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	p := expfmt.NewTextParser(model.UTF8Validation)
	fams, err := p.TextToMetricFamilies(strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("scrape does not parse: %v", err)
	}
	for _, name := range []string{"hush_events_total", "hush_http_requests_total", "hush_http_request_duration_seconds", "go_goroutines"} {
		if _, ok := fams[name]; !ok {
			t.Errorf("missing family %s", name)
		}
	}
	if strings.Contains(string(body), "SECRET-ID-123") || strings.Contains(string(body), "a@b.c") {
		t.Fatal("identifiers leaked into metrics")
	}
	if !strings.Contains(string(body), `route="GET /api/secrets/{id}"`) {
		t.Error("route pattern label missing")
	}
}

// H6: the dedicated metrics listener sends its own protective headers.
func TestListenerHandlerHeaders(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	New().ListenerHandler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	h := rec.Header()
	if rec.Code != 200 || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" ||
		h.Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" {
		t.Fatalf("%d %v", rec.Code, h)
	}
}

// HTTP method labels come from a fixed set (bounded cardinality).
func TestMethodLabelsBounded(t *testing.T) {
	t.Parallel()

	m := New()
	for _, meth := range []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "M00000001", "M00000002", "get"} {
		m.ObserveHTTP("/x", meth, 200, 0.01)
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	body := rec.Body.String()
	if n := strings.Count(body, "hush_http_requests_total{"); n != 6 {
		t.Fatalf("%d series, want 6 (GET HEAD POST PUT DELETE OTHER)", n)
	}
	if !strings.Contains(body, `method="OTHER"`) || strings.Contains(body, "M00000001") {
		t.Fatal("unknown methods not folded into OTHER")
	}
}
