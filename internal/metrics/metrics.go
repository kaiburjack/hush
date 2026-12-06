// Package metrics exposes Prometheus metrics. No secret identifiers or
// user data are ever used as label values.
package metrics

import (
	"context"
	"net/http"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/HBTGmbH/hush/internal/events"
)

type Metrics struct {
	Registry  *prometheus.Registry
	events    *prometheus.CounterVec
	requests  *prometheus.CounterVec
	duration  *prometheus.HistogramVec
	webhooks  *prometheus.CounterVec
	emails    *prometheus.CounterVec
	fileBytes prometheus.Counter
}

func New() *Metrics {
	r := prometheus.NewRegistry()
	m := &Metrics{
		Registry: r,
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hush_events_total", Help: "Lifecycle events by type.",
		}, []string{"event", "reason"}),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hush_http_requests_total", Help: "HTTP requests by route and status code.",
		}, []string{"route", "method", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "hush_http_request_duration_seconds", Help: "HTTP request latency by route.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route"}),
		webhooks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hush_webhook_deliveries_total", Help: "Webhook deliveries by event and final outcome (delivered, failed, dropped).",
		}, []string{"event", "outcome"}),
		emails: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hush_email_deliveries_total", Help: "Mails by event (secret.viewed, request.fulfilled, recipient.code) and outcome (sent, failed, dropped).",
		}, []string{"event", "outcome"}),
		fileBytes: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "hush_file_upload_bytes_total", Help: "Encrypted file bytes uploaded.",
		}),
	}
	r.MustRegister(m.events, m.requests, m.duration, m.webhooks, m.emails, m.fileBytes,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return m
}

func (m *Metrics) Handle(_ context.Context, e events.Event) {
	reason, _ := e.Details["reason"].(string)
	m.events.WithLabelValues(string(e.Type), reason).Inc()
}

// methodLabel maps a request method to a fixed set, so arbitrary method
// tokens can't create unbounded label values.
func methodLabel(m string) string {
	switch m {
	case "GET", "HEAD", "POST", "PUT", "DELETE":
		return m
	}
	return "OTHER"
}

func (m *Metrics) ObserveHTTP(route, method string, code int, seconds float64) {
	m.requests.WithLabelValues(route, methodLabel(method), strconv.Itoa(code)).Inc()
	m.duration.WithLabelValues(route).Observe(seconds)
}

// WebhookOutcome counts a webhook delivery's final outcome.
func (m *Metrics) WebhookOutcome(event, outcome string) {
	m.webhooks.WithLabelValues(event, outcome).Inc()
}

// EmailResult counts a mail's final outcome.
func (m *Metrics) EmailResult(event, outcome string) { m.emails.WithLabelValues(event, outcome).Inc() }

func (m *Metrics) FileBytes(n int64) { m.fileBytes.Add(float64(n)) }

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}

// ListenerHandler is Handler for the dedicated metrics listener, which
// bypasses the main server's header middleware.
func (m *Metrics) ListenerHandler() http.Handler {
	h := m.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.ServeHTTP(w, r)
	})
}
