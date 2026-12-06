package mail

import (
	"errors"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/mail/mailtest"
)

type outcomes struct {
	mu  sync.Mutex
	got []string
}

func (o *outcomes) add(event, outcome string) {
	o.mu.Lock()
	o.got = append(o.got, event+"/"+outcome)
	o.mu.Unlock()
}

func (o *outcomes) wait(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		o.mu.Lock()
		g := append([]string(nil), o.got...)
		o.mu.Unlock()
		if len(g) >= n {
			return g
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d outcomes, got %v", n, g)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func start(t *testing.T, opts mailtest.Options) *mailtest.Server {
	t.Helper()
	srv, err := mailtest.Start("127.0.0.1:0", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := srv.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	return srv
}

func newMailer(t *testing.T, srv *mailtest.Server, cfg config.SMTP, o *outcomes) *Mailer {
	t.Helper()
	cfg.Host, cfg.Port = "127.0.0.1", srv.Port()
	if cfg.From == "" {
		cfg.From = "hush@example.com"
	}
	m := New(cfg, "Acme Vault", WithTLSConfig(srv.ClientTLS()), WithBackoff([]time.Duration{time.Millisecond, time.Millisecond}), WithTimeout(5*time.Second))
	m.OnResult = o.add
	t.Cleanup(m.Close)
	return m
}

func TestDeliveryModes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		srvOpts mailtest.Options
		cfg     config.SMTP
		wantTLS bool
	}{
		{"starttls+auth", mailtest.Options{StartTLS: true, RequireTLS: true, User: "u", Password: "p"}, config.SMTP{TLS: "starttls", User: "u", Password: "p"}, true},
		{"implicit", mailtest.Options{Implicit: true}, config.SMTP{TLS: "implicit"}, true},
		{"none (trusted relay)", mailtest.Options{}, config.SMTP{TLS: "none"}, false},
		{"none with plaintext auth", mailtest.Options{User: "u", Password: "p"}, config.SMTP{TLS: "none", User: "u", Password: "p"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			srv := start(t, c.srvOpts)
			var o outcomes
			m := newMailer(t, srv, c.cfg, &o)
			if !m.Send(Message{To: "Bob@Example.com", Subject: "Hush: your secret was viewed ✓", Body: "Line one\nZeile zwei: äöü\n.leading dot", Event: "secret.viewed"}) {
				t.Fatal("dropped")
			}
			if got := o.wait(t, 1); got[0] != "secret.viewed/sent" {
				t.Fatalf("outcome %v", got)
			}
			msgs := srv.Wait(1, 5*time.Second)
			if len(msgs) != 1 {
				t.Fatalf("messages %d", len(msgs))
			}
			got := msgs[0]
			if got.TLS != c.wantTLS || got.From != "hush@example.com" || len(got.To) != 1 || got.To[0] != "Bob@Example.com" {
				t.Fatalf("envelope %+v", got)
			}
			if got.Subject != "Hush: your secret was viewed ✓" || got.Text != "Line one\nZeile zwei: äöü\n.leading dot\n" {
				t.Fatalf("content subject=%q text=%q", got.Subject, got.Text)
			}
			if !strings.Contains(got.Raw, `From: "Acme Vault" <hush@example.com>`) || !strings.Contains(got.Raw, "Auto-Submitted: auto-generated") {
				t.Fatalf("headers:\n%s", got.Raw)
			}
		})
	}
}

func TestNoPlaintextFallback(t *testing.T) {
	t.Parallel()

	// The server offers no STARTTLS: starttls mode must refuse, not downgrade.
	srv := start(t, mailtest.Options{})
	var o outcomes
	m := newMailer(t, srv, config.SMTP{TLS: "starttls"}, &o)
	m.Send(Message{To: "a@b.c", Subject: "s", Body: "b", Event: "secret.viewed"})
	if got := o.wait(t, 1); got[0] != "secret.viewed/failed" {
		t.Fatalf("outcome %v", got)
	}
	if n := len(srv.Messages()); n != 0 {
		t.Fatalf("mail sent in plaintext: %d", n)
	}
}

func TestUntrustedCertificateRefused(t *testing.T) {
	t.Parallel()

	srv := start(t, mailtest.Options{StartTLS: true})
	var o outcomes
	cfg := config.SMTP{Host: "127.0.0.1", Port: srv.Port(), From: "h@example.com", TLS: "starttls"}
	m := New(cfg, "Hush", WithBackoff(nil), WithTimeout(5*time.Second)) // system roots only
	m.OnResult = o.add
	defer m.Close()
	m.Send(Message{To: "a@b.c", Subject: "s", Body: "b", Event: "x"})
	if got := o.wait(t, 1); got[0] != "x/failed" || len(srv.Messages()) != 0 {
		t.Fatalf("outcome %v msgs %d", got, len(srv.Messages()))
	}
}

func TestCredentialsNeverSentUnencryptedUnlessNone(t *testing.T) {
	t.Parallel()

	if _, _, err := (plainAuth{user: "u", pass: "p"}).Start(nil); err == nil || Retryable(err) {
		t.Fatalf("plaintext auth allowed: %v", err)
	}
	if _, _, err := (plainAuth{user: "u", pass: "p", allowPlain: true}).Start(nil); err != nil {
		t.Fatal(err)
	}
	if _, b, err := (plainAuth{user: "u", pass: "p", encrypted: true}).Start(nil); err != nil || string(b) != "\x00u\x00p" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := (plainAuth{}).Next(nil, true); err == nil {
		t.Fatal("challenge accepted")
	}
}

func TestRetriesTemporaryButNotPermanentFailures(t *testing.T) {
	t.Parallel()

	srv := start(t, mailtest.Options{})
	var o outcomes
	m := newMailer(t, srv, config.SMTP{TLS: "none"}, &o)

	srv.FailNext(451, 451) // two temporary refusals, then success (3 attempts total)
	m.Send(Message{To: "a@b.c", Subject: "s", Body: "b", Event: "temp"})
	if got := o.wait(t, 1); got[0] != "temp/sent" || len(srv.Messages()) != 1 {
		t.Fatalf("outcome %v msgs %d", got, len(srv.Messages()))
	}

	srv.FailNext(451, 451, 451) // gives up after 3 attempts
	m.Send(Message{To: "a@b.c", Subject: "s", Body: "b", Event: "temp3"})
	if got := o.wait(t, 2); got[1] != "temp3/failed" || len(srv.Messages()) != 1 {
		t.Fatalf("outcome %v", got)
	}

	srv.FailNext(550) // permanent: exactly one attempt, the next mail is unaffected
	m.Send(Message{To: "a@b.c", Subject: "s", Body: "b", Event: "perm"})
	if got := o.wait(t, 3); got[2] != "perm/failed" {
		t.Fatalf("outcome %v", got)
	}
	m.Send(Message{To: "a@b.c", Subject: "s", Body: "b", Event: "after"})
	if got := o.wait(t, 4); got[3] != "after/sent" {
		t.Fatalf("outcome %v", got)
	}
	if msgs := srv.Messages(); len(msgs) != 2 {
		t.Fatalf("messages %d", len(msgs))
	}
}

func TestBadAuthIsPermanent(t *testing.T) {
	t.Parallel()

	srv := start(t, mailtest.Options{StartTLS: true, User: "u", Password: "right"})
	var o outcomes
	m := newMailer(t, srv, config.SMTP{TLS: "starttls", User: "u", Password: "wrong"}, &o)
	m.Send(Message{To: "a@b.c", Subject: "s", Body: "b", Event: "auth"})
	if got := o.wait(t, 1); got[0] != "auth/failed" {
		t.Fatalf("outcome %v", got)
	}
}

func TestUnreachableServerFails(t *testing.T) {
	t.Parallel()

	var o outcomes
	m := New(config.SMTP{Host: "127.0.0.1", Port: 1, From: "h@example.com", TLS: "none"}, "Hush",
		WithBackoff([]time.Duration{time.Millisecond}), WithTimeout(time.Second))
	m.OnResult = o.add
	defer m.Close()
	m.Send(Message{To: "a@b.c", Subject: "s", Body: "b", Event: "down"})
	if got := o.wait(t, 1); got[0] != "down/failed" {
		t.Fatalf("outcome %v", got)
	}
}

func TestInvalidRecipientIsPermanentAndQueueFullDrops(t *testing.T) {
	t.Parallel()

	m := &Mailer{cfg: config.SMTP{From: "h@example.com"}, queue: make(chan Message, 1)}
	var o outcomes
	m.OnResult = o.add
	if err := m.sendOnce(Message{To: "a@b.c\r\nBcc: x@y.z"}); err == nil || Retryable(err) {
		t.Fatalf("header injection accepted: %v", err)
	}
	if !m.Send(Message{Event: "one"}) || m.Send(Message{Event: "two"}) {
		t.Fatal("queue capacity")
	}
	if got := o.wait(t, 1); got[0] != "two/dropped" {
		t.Fatalf("outcome %v", got)
	}
}

func TestRetryable(t *testing.T) {
	t.Parallel()

	cases := map[error]bool{
		nil:                                            false,
		errors.New("dial tcp: refused"):                true,
		&textproto.Error{Code: 421, Msg: "busy"}:       true,
		&textproto.Error{Code: 550, Msg: "no"}:         false,
		permanentError{err: errors.New("bad address")}: false,
	}
	for err, want := range cases {
		if Retryable(err) != want {
			t.Errorf("Retryable(%v) = %v", err, !want)
		}
	}
}

func TestComposeIsSafe(t *testing.T) {
	t.Parallel()

	b, err := Compose("Evil\r\nBcc: x@y.z", "h@example.com", "a@b.c", "Subj\r\nBcc: x@y.z", "body", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	head, _, _ := strings.Cut(string(b), "\r\n\r\n")
	if strings.Contains(head, "\r\nBcc:") {
		t.Fatalf("header injection:\n%s", head)
	}
	if _, err := Compose("n", "h@example.com", "a@b.c>\r\nX: y", "s", "b", time.Now()); err == nil {
		t.Fatal("bad address accepted")
	}
}
