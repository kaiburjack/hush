package mail

import (
	"bufio"
	"bytes"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/mail/mailtest"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// echoingMTA rejects every RCPT with a reply that echoes the address, as
// real MTAs do ("550 5.1.1 <bob@x>: Recipient address rejected").
func echoingMTA(t *testing.T) int {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() }) // best effort: only stops the accept loop
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }() // best effort: the session is over
				r, w := bufio.NewReader(c), bufio.NewWriter(c)
				// A write error surfaces as a read error on the next line.
				say := func(s string) { _, _ = w.WriteString(s + "\r\n"); _ = w.Flush() }
				say("220 mx ESMTP")
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimSpace(l)
					switch {
					case strings.HasPrefix(l, "RCPT"):
						addr := l[strings.Index(l, "<")+1 : strings.Index(l, ">")]
						say("550 5.1.1 <" + addr + ">: Recipient address rejected: User unknown")
					case strings.HasPrefix(l, "QUIT"):
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}(c)
		}
	}()
	a, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %T", ln.Addr())
	}
	return a.Port
}

// L3: the SMTP server's reply text never reaches the logs, only its code.
func TestDeliveryErrorsDoNotLogServerText(t *testing.T) {
	t.Parallel()

	port := echoingMTA(t)
	var logs lockedBuf
	done := make(chan string, 1)
	m := New(config.SMTP{Host: "127.0.0.1", Port: port, TLS: "none", From: "hush@example.com"}, "Hush", WithBackoff(nil),
		WithLogger(slog.New(slog.NewTextHandler(&logs, nil))))
	m.OnResult = func(_, o string) { done <- o }
	m.Send(Message{To: "bob.private@partner.test", Subject: "s", Body: "b", Event: EventCode})
	select {
	case o := <-done:
		if o != OutcomeFailed {
			t.Fatalf("outcome %s", o)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
	m.Close()
	out := logs.String()
	for _, leak := range []string{"bob.private", "partner.test", "Recipient address rejected"} {
		if strings.Contains(out, leak) {
			t.Fatalf("log leaks %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "smtp 550") {
		t.Fatalf("log lacks the reply code:\n%s", out)
	}
}

func TestErrorClass(t *testing.T) {
	t.Parallel()

	if got := ErrorClass(errNoSTARTTLS); got != "no starttls" {
		t.Error(got)
	}
	if got := ErrorClass(permanentError{err: net.ErrClosed, class: "invalid recipient address"}); got != "rejected locally: invalid recipient address" {
		t.Error(got)
	}
	d := net.Dialer{Timeout: time.Second}
	_, err := d.DialContext(t.Context(), "tcp", "127.0.0.1:1")
	if got := ErrorClass(err); got != "network" {
		t.Errorf("dial error class %q (%v)", got, err)
	}
}

// L2: a flood of email codes fills only the code queue; notifications keep
// their reserved slots.
func TestCodesCannotStarveNotifications(t *testing.T) {
	t.Parallel()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }() // best effort: only stops the accept loop
	var conns []net.Conn
	var mu sync.Mutex
	go func() { // accept and never answer: the worker blocks on the first mail
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		for _, c := range conns {
			_ = c.Close() // best effort: frees the blocked worker
		}
		mu.Unlock()
	}()
	la, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %T", ln.Addr())
	}
	m := New(config.SMTP{Host: "127.0.0.1", Port: la.Port, TLS: "none", From: "hush@example.com"}, "Hush",
		WithBackoff(nil), WithTimeout(2*time.Second))
	defer m.Close()
	accepted := 0
	for range 400 {
		if m.Send(Message{To: "x@example.com", Subject: "code", Body: "b", Event: EventCode}) {
			accepted++
		}
	}
	if accepted > codeSlots+1 {
		t.Fatalf("%d code mails accepted, want at most %d", accepted, codeSlots+1)
	}
	for i := range notifySlots {
		if !m.Send(Message{To: "a@example.com", Subject: "viewed", Body: "b", Event: "secret.viewed"}) {
			t.Fatalf("notification %d dropped behind a code flood", i)
		}
	}
}

// R4: once the server accepted DATA, the mail is delivered: a failure
// afterwards (QUIT on a dropped connection) is not retried.
func TestNoRetryAfterDataAccepted(t *testing.T) {
	t.Parallel()

	sink, err := mailtest.Start("127.0.0.1:0", mailtest.Options{DropAfterData: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := sink.Close(); cerr != nil {
			t.Error(cerr)
		}
	}()
	var o outcomes
	m := New(config.SMTP{Host: "127.0.0.1", Port: sink.Port(), TLS: "none", From: "hush@example.com"}, "Hush",
		WithBackoff([]time.Duration{10 * time.Millisecond, 10 * time.Millisecond}))
	m.OnResult = o.add
	m.Send(Message{To: "bob@example.com", Subject: "code", Body: "123456", Event: EventCode})
	if got := o.wait(t, 1); got[0] != EventCode+"/"+OutcomeSent {
		t.Fatalf("outcome %v", got)
	}
	time.Sleep(200 * time.Millisecond)
	m.Close()
	if n := len(sink.Messages()); n != 1 {
		t.Fatalf("%d messages delivered, want exactly 1", n)
	}
}

func TestMailJitterAndRateLimit(t *testing.T) {
	t.Parallel()

	for range 1000 {
		if j := jitter(10 * time.Second); j < 8*time.Second || j > 12*time.Second {
			t.Fatalf("jitter %v", j)
		}
	}
	m := New(config.SMTP{Host: "127.0.0.1", From: "hush@example.com", MaxPerMinute: 60}, "Hush")
	defer m.Close()
	if m.limiter == nil || m.limiter.Limit() != 1 || m.limiter.Burst() != 10 {
		t.Fatalf("limiter %+v", m.limiter)
	}
	u := New(config.SMTP{Host: "127.0.0.1", From: "hush@example.com"}, "Hush")
	defer u.Close()
	if u.limiter != nil {
		t.Fatal("max_per_minute 0 should be unlimited")
	}
}
