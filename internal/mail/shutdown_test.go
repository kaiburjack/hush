package mail

import (
	"context"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/mail/mailtest"
)

// Shutdown delivers everything queued when the budget allows it.
func TestShutdownFlushesQueue(t *testing.T) {
	t.Parallel()

	srv := start(t, mailtest.Options{StartTLS: true})
	o := &outcomes{}
	m := newMailer(t, srv, config.SMTP{TLS: "starttls"}, o)
	for range 5 {
		if !m.Send(Message{To: "bob@example.com", Subject: "s", Body: "b", Event: "secret.viewed"}) {
			t.Fatal("queue refused")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if n := m.Shutdown(ctx); n != 0 {
		t.Fatalf("dropped %d", n)
	}
	if got := len(srv.Messages()); got != 5 {
		t.Fatalf("delivered %d of 5", got)
	}
	// After shutdown, new mail is refused and counted.
	if m.Send(Message{To: "bob@example.com", Event: "secret.viewed"}) {
		t.Fatal("accepted after shutdown")
	}
}

// When the budget runs out, what is still queued is dropped and counted.
func TestShutdownCountsDropped(t *testing.T) {
	t.Parallel()

	srv := start(t, mailtest.Options{StartTLS: true})
	o := &outcomes{}
	// One mail per minute: the first goes out, the rest wait on the limiter.
	m := newMailer(t, srv, config.SMTP{TLS: "starttls", MaxPerMinute: 1}, o)
	for range 4 {
		m.Send(Message{To: "bob@example.com", Subject: "s", Body: "b", Event: "secret.viewed"})
	}
	srv.Wait(1, 5*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	n := m.Shutdown(ctx)
	if n != 3 {
		t.Fatalf("dropped %d, want 3 (outcomes %v)", n, o.wait(t, 4))
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("Shutdown overran its budget")
	}
	dropped := 0
	for _, g := range o.wait(t, 4) {
		if g == "secret.viewed/dropped" {
			dropped++
		}
	}
	if dropped != 3 {
		t.Fatalf("outcomes %v", o.got)
	}
}
