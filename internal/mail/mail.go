// Package mail sends plain-text notification mails over SMTP from a
// background queue, so a slow or unreachable mail server never delays or
// fails the request that triggered the mail (modelled on Yopass).
//
// TLS is mandatory unless the config says tls: none: with starttls the
// server must offer STARTTLS and present a valid certificate, and there is
// no fallback to plaintext.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/HBTGmbH/hush/internal/config"
)

// Message is one plain-text mail. Event names the trigger for metrics
// ("secret.viewed", "request.fulfilled", "recipient.code").
type Message struct {
	To      string
	Subject string
	Body    string
	Event   string
}

// Sender is what the server depends on (fakes in tests).
type Sender interface {
	// Send queues msg and reports whether it was accepted (false = dropped).
	Send(msg Message) bool
}

// Outcomes reported to OnResult.
const (
	OutcomeSent    = "sent"
	OutcomeFailed  = "failed"
	OutcomeDropped = "dropped"
)

type Mailer struct {
	cfg      config.SMTP
	fromName string
	tlsConf  *tls.Config
	dialer   func(ctx context.Context, network, addr string) (net.Conn, error)
	backoff  []time.Duration
	timeout  time.Duration

	// Two queues so a flood of email codes can't starve notifications (and
	// vice versa): codes get codeSlots, everything else notifySlots.
	codes  chan Message
	queue  chan Message
	wg     sync.WaitGroup
	ctx    context.Context
	cancel context.CancelFunc
	// drain (closed by Shutdown) makes the worker exit once both queues
	// are empty; closing makes Send refuse new mail.
	drain     chan struct{}
	drainOnce sync.Once
	closing   atomic.Bool

	// OnResult is called once per message with its final outcome.
	OnResult func(event, outcome string)

	limiter *rate.Limiter // smtp.max_per_minute; nil = unlimited
	dropped atomic.Int64  // dropped at shutdown (queued, rate-waiting or cancelled)
	log     *slog.Logger  // nil: slog.Default()
}

func (m *Mailer) logger() *slog.Logger {
	if m.log != nil {
		return m.log
	}
	return slog.Default()
}

type Option func(*Mailer)

// WithTLSConfig overrides the TLS client config (tests: trust a self-signed CA).
func WithTLSConfig(c *tls.Config) Option { return func(m *Mailer) { m.tlsConf = c } }

// WithBackoff overrides the retry delays (len = retries; attempts = len+1).
func WithBackoff(b []time.Duration) Option { return func(m *Mailer) { m.backoff = b } }

// WithLogger sends the mailer's logs to l instead of slog.Default().
func WithLogger(l *slog.Logger) Option { return func(m *Mailer) { m.log = l } }

// WithTimeout overrides the per-attempt timeout.
func WithTimeout(d time.Duration) Option { return func(m *Mailer) { m.timeout = d } }

// New starts a mailer with one worker. fromName (the app name) is used as
// the sender's display name.
func New(cfg config.SMTP, fromName string, opts ...Option) *Mailer {
	ctx, cancel := context.WithCancel(context.Background())
	m := &Mailer{
		cfg:      cfg,
		fromName: sanitizeHeader(fromName),
		tlsConf:  &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12},
		dialer:   (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		backoff:  []time.Duration{2 * time.Second, 10 * time.Second},
		timeout:  30 * time.Second,
		codes:    make(chan Message, codeSlots),
		queue:    make(chan Message, notifySlots),
		ctx:      ctx,
		cancel:   cancel,
		drain:    make(chan struct{}),
	}
	if cfg.MaxPerMinute > 0 {
		m.limiter = rate.NewLimiter(rate.Limit(float64(cfg.MaxPerMinute)/60), max(1, min(cfg.MaxPerMinute/6, 10)))
	}
	for _, o := range opts {
		o(m)
	}
	if m.tlsConf.ServerName == "" {
		m.tlsConf = m.tlsConf.Clone()
		m.tlsConf.ServerName = cfg.Host
	}
	m.wg.Add(1)
	go m.worker()
	return m
}

// EventCode marks email-code mails (their own queue).
const EventCode = "recipient.code"

// Queue sizes: 256 messages in all, 64 of them reserved for notifications.
const (
	codeSlots   = 192
	notifySlots = 64
)

func (m *Mailer) Send(msg Message) bool {
	if m.closing.Load() {
		m.logger().Warn("mailer shutting down; dropping message", "event", msg.Event)
		m.report(msg.Event, OutcomeDropped)
		return false
	}
	q := m.queue
	if msg.Event == EventCode {
		q = m.codes
	}
	select {
	case q <- msg:
		return true
	default:
		m.logger().Error("mail queue full; dropping message", "event", msg.Event)
		m.report(msg.Event, OutcomeDropped)
		return false
	}
}

// Close stops the worker after the message in flight. Queued mail is
// dropped (counted and logged), like Yopass's in-memory queue; Shutdown
// flushes first.
func (m *Mailer) Close() { m.stop() }

// Shutdown stops accepting mail and delivers what is queued until ctx
// ends; then it stops like Close. It returns how many messages were
// dropped (still queued, or in flight when ctx ended).
func (m *Mailer) Shutdown(ctx context.Context) int {
	m.closing.Store(true)
	m.drainOnce.Do(func() { close(m.drain) })
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return m.stop()
}

func (m *Mailer) stop() int {
	m.closing.Store(true)
	m.cancel()
	m.wg.Wait()
	n := int(m.dropped.Load())
	for {
		var msg Message
		select {
		case msg = <-m.queue:
		case msg = <-m.codes:
		default:
			if n > 0 {
				m.logger().Warn("mailer stopped: undelivered mail dropped", "count", n)
			}
			return n
		}
		n++
		m.dropped.Add(1)
		m.report(msg.Event, OutcomeDropped)
	}
}

func (m *Mailer) report(event, outcome string) {
	if m.OnResult != nil {
		m.OnResult(event, outcome)
	}
}

// jitter spreads a retry delay by ±20%.
func jitter(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.8 + 0.4*mrand.Float64())) //nolint:gosec // G404: retry jitter needs no unpredictability, crypto/rand would add nothing

}

func (m *Mailer) worker() {
	defer m.wg.Done()
	for {
		var msg Message
		select {
		case <-m.ctx.Done():
			return
		case msg = <-m.queue:
		case msg = <-m.codes:
		case <-m.drain:
			select { // flushing: exit once both queues are empty
			case msg = <-m.queue:
			case msg = <-m.codes:
			default:
				return
			}
		}
		// Global send rate (smtp.max_per_minute), to stay under provider limits.
		if m.limiter != nil && m.limiter.Wait(m.ctx) != nil {
			m.dropped.Add(1)
			m.report(msg.Event, OutcomeDropped)
			continue
		}
		m.deliver(msg)
	}
}

func (m *Mailer) deliver(msg Message) {
	for attempt := 0; ; attempt++ {
		err := m.sendOnce(msg)
		if err == nil {
			m.report(msg.Event, OutcomeSent)
			return
		}
		if m.ctx.Err() != nil { // cut off by shutdown
			m.dropped.Add(1)
			m.report(msg.Event, OutcomeDropped)
			return
		}
		if !Retryable(err) || attempt >= len(m.backoff) {
			// Never log the recipient address, the body, or the server's
			// reply text (MTAs echo the address in it): only an error class.
			m.logger().Error("mail delivery failed", "event", msg.Event, "attempts", attempt+1, "reason", ErrorClass(err))
			m.report(msg.Event, OutcomeFailed)
			return
		}
		m.logger().Warn("mail delivery failed; retrying", "event", msg.Event, "reason", ErrorClass(err))
		select {
		case <-time.After(jitter(m.backoff[attempt])):
		case <-m.ctx.Done():
			m.dropped.Add(1)
			m.report(msg.Event, OutcomeDropped)
			return
		}
	}
}

// permanentError marks failures that can't succeed on retry.
type permanentError struct {
	err   error
	class string // log-safe description
}

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

// Retryable reports whether a delivery error may succeed later: connection
// and TLS failures and 4xx SMTP replies are; 5xx replies and bad messages
// are not.
func Retryable(err error) bool {
	if err == nil {
		return false
	}
	var pe permanentError
	if errors.As(err, &pe) {
		return false
	}
	var te *textproto.Error
	if errors.As(err, &te) {
		return te.Code >= 400 && te.Code < 500
	}
	return true
}

// ErrorClass describes a delivery error without any server-supplied text:
// the SMTP reply code ("smtp 550"), or the class of transport failure.
func ErrorClass(err error) string {
	var te *textproto.Error
	var pe permanentError
	var ne net.Error
	var tlsErr *tls.CertificateVerificationError
	var recErr tls.RecordHeaderError
	var alert tls.AlertError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &te):
		return "smtp " + strconv.Itoa(te.Code)
	case errors.Is(err, errNoSTARTTLS):
		return "no starttls"
	case errors.As(err, &pe):
		return "rejected locally: " + pe.class
	case errors.As(err, &tlsErr), errors.As(err, &recErr), errors.As(err, &alert):
		return "tls"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.As(err, &ne):
		return "network"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed"
	}
	return "protocol"
}

var errNoSTARTTLS = errors.New("smtp server does not offer STARTTLS (refusing to send in plaintext)")

func (m *Mailer) sendOnce(msg Message) error {
	from, err := mail.ParseAddress(m.cfg.From)
	if err != nil {
		return permanentError{fmt.Errorf("invalid from address: %w", err), "invalid from address"}
	}
	to, err := mail.ParseAddress(msg.To)
	if err != nil || strings.ContainsAny(msg.To, "\r\n") {
		return permanentError{errors.New("invalid recipient address"), "invalid recipient address"}
	}
	data, err := Compose(m.fromName, from.Address, to.Address, msg.Subject, msg.Body, time.Now())
	if err != nil {
		return permanentError{err, "invalid message"}
	}

	ctx, cancel := context.WithTimeout(m.ctx, m.timeout)
	defer cancel()
	addr := net.JoinHostPort(m.cfg.Host, strconv.Itoa(m.cfg.EffectivePort()))
	conn, err := m.dialer(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		if err = conn.SetDeadline(dl); err != nil {
			_ = conn.Close() // best effort: the deadline error is what we report
			return err
		}
	}
	if m.cfg.TLS == "implicit" {
		tc := tls.Client(conn, m.tlsConf)
		if err = tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close() // best effort: the handshake error is what we report
			return err
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		_ = conn.Close() // best effort: the greeting error is what we report
		return err
	}
	// After a successful QUIT the connection is already closed and Close
	// reports that; on failure paths the original error is what matters.
	defer func() { _ = c.Close() }()
	err = c.Hello("localhost")
	if err != nil {
		return err
	}
	encrypted := m.cfg.TLS == "implicit"
	if m.cfg.TLS == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errNoSTARTTLS
		}
		err = c.StartTLS(m.tlsConf)
		if err != nil {
			return err
		}
		encrypted = true
	}
	if m.cfg.User != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return permanentError{errors.New("smtp server does not support AUTH"), "server does not support AUTH"}
		}
		err = c.Auth(plainAuth{user: m.cfg.User, pass: m.cfg.Password, encrypted: encrypted, allowPlain: m.cfg.TLS == "none"})
		if err != nil {
			return err
		}
	}
	err = c.Mail(from.Address)
	if err != nil {
		return err
	}
	err = c.Rcpt(to.Address)
	if err != nil {
		return err
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	if _, err = wc.Write(data); err != nil {
		_ = wc.Close() // best effort: the write error is what we report
		return err
	}
	err = wc.Close()
	if err != nil {
		return err
	}
	// The server accepted the message (250 after "."): it is delivered. A
	// failing QUIT must not trigger a retry, or the recipient gets the code
	// or notification twice.
	_ = c.Quit()
	return nil
}

// plainAuth is AUTH PLAIN. Unlike net/smtp.PlainAuth it allows an
// unencrypted connection when (and only when) the operator chose tls: none.
type plainAuth struct {
	user, pass            string
	encrypted, allowPlain bool
}

func (a plainAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	if !a.encrypted && !a.allowPlain {
		return "", nil, permanentError{errors.New("refusing to send credentials over an unencrypted connection"), "refusing plaintext AUTH"}
	}
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}

func (a plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected server challenge")
	}
	return nil, nil
}

// sanitizeHeader removes characters that could break out of a header.
func sanitizeHeader(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// Compose builds an RFC 5322 plain-text message (quoted-printable UTF-8 body).
func Compose(fromName, from, to, subject, body string, now time.Time) ([]byte, error) {
	if strings.ContainsAny(from+to, "\r\n<>\"") {
		return nil, errors.New("invalid address")
	}
	var b bytes.Buffer
	id := make([]byte, 12)
	rand.Read(id)
	host := "hush.invalid"
	if at := strings.LastIndexByte(from, '@'); at >= 0 {
		host = from[at+1:]
	}
	fromHdr := (&mail.Address{Name: sanitizeHeader(fromName), Address: from}).String()
	fmt.Fprintf(&b, "From: %s\r\n", fromHdr)
	fmt.Fprintf(&b, "To: <%s>\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", sanitizeHeader(subject)))
	fmt.Fprintf(&b, "Date: %s\r\n", now.UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(id), host)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nAuto-Submitted: auto-generated\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	b.WriteString("\r\n")
	return b.Bytes(), nil
}
