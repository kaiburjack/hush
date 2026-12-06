// Package mailtest is an in-process SMTP server for tests and local
// development. It supports EHLO, STARTTLS (self-signed), implicit TLS,
// AUTH PLAIN, MAIL, RCPT, DATA, RSET, NOOP and QUIT, records every message
// and can inject failures.
package mailtest

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"sync"
	"time"
)

// Message is a received mail.
type Message struct {
	Time    time.Time `json:"time"`
	From    string    `json:"from"`
	To      []string  `json:"to"`
	Subject string    `json:"subject"`
	Text    string    `json:"text"` // decoded body
	Raw     string    `json:"raw"`
	TLS     bool      `json:"tls"`
	User    string    `json:"user,omitempty"` // authenticated user, if any
}

// Options configures the server.
type Options struct {
	// StartTLS offers STARTTLS with a self-signed certificate.
	StartTLS bool
	// Implicit wraps every connection in TLS from the first byte.
	Implicit bool
	// User/Password enable AUTH PLAIN; when set, MAIL requires authentication.
	User, Password string
	// RequireTLS refuses MAIL before STARTTLS (530).
	RequireTLS bool
	// OnMessage is called for every received message (optional).
	OnMessage func(Message)
	// DropAfterData closes the connection right after accepting a message
	// (the 250 after DATA), so the client's QUIT fails.
	DropAfterData bool
	// Keep is how many messages Messages() retains (the most recent);
	// 0 means DefaultKeep. Older ones are only seen by OnMessage.
	Keep int
}

// DefaultKeep bounds the in-memory message list.
const DefaultKeep = 1000

// MaxLine bounds one SMTP command or DATA line; longer lines end the session.
const MaxLine = 1 << 20

// maxData bounds one message (the advertised SIZE).
const maxData = 10 << 20

var errLineTooLong = errors.New("line too long")

type Server struct {
	opts    Options
	ln      net.Listener
	tlsConf *tls.Config
	pool    *x509.CertPool

	mu       sync.Mutex
	msgs     []Message
	failures []int // SMTP codes to answer DATA with, consumed in order
	notify   chan struct{}
	wg       sync.WaitGroup

	// ctx is cancelled by Close, aborting in-flight TLS handshakes.
	ctx    context.Context
	cancel context.CancelFunc
}

// Start listens on addr ("127.0.0.1:0" for a random port).
func Start(addr string, opts Options) (*Server, error) {
	cert, pool, err := selfSigned()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{opts: opts, pool: pool, notify: make(chan struct{}, 1), ctx: ctx, cancel: cancel,
		tlsConf: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		cancel()
		return nil, err
	}
	s.ln = ln
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *Server) keep() int {
	if s.opts.Keep > 0 {
		return s.opts.Keep
	}
	return DefaultKeep
}

// Addr is the listening address (host:port).
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Port is the listening port.
func (s *Server) Port() int {
	if a, ok := s.ln.Addr().(*net.TCPAddr); ok {
		return a.Port
	}
	return 0
}

// ClientTLS returns a client config trusting the self-signed certificate.
func (s *Server) ClientTLS() *tls.Config {
	return &tls.Config{RootCAs: s.pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
}

// FailNext makes the next DATA commands answer with these codes (e.g. 451, 550).
func (s *Server) FailNext(codes ...int) {
	s.mu.Lock()
	s.failures = append(s.failures, codes...)
	s.mu.Unlock()
}

// Messages returns a copy of everything received so far.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.msgs...)
}

// Wait blocks until at least n messages arrived or timeout passes.
func (s *Server) Wait(n int, timeout time.Duration) []Message {
	deadline := time.After(timeout)
	for {
		if m := s.Messages(); len(m) >= n {
			return m
		}
		select {
		case <-s.notify:
		case <-deadline:
			return s.Messages()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (s *Server) Close() error {
	err := s.ln.Close()
	s.cancel()
	s.wg.Wait()
	return err
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { _ = c.Close() }() // best effort: the session is over either way
			if c.SetDeadline(time.Now().Add(time.Minute)) != nil {
				return
			}
			if s.opts.Implicit {
				tc := tls.Server(c, s.tlsConf)
				if tc.HandshakeContext(s.ctx) != nil {
					return
				}
				s.session(tc, true)
				return
			}
			s.session(c, false)
		}()
	}
}

type conn struct {
	c  net.Conn
	r  *bufio.Reader
	w  *bufio.Writer
	tl bool
}

func (c *conn) reply(format string, args ...any) {
	// Write errors are deliberately dropped: a broken connection makes the
	// session's next read fail, which ends it.
	_, _ = fmt.Fprintf(c.w, format+"\r\n", args...)
	_ = c.w.Flush()
}

// line reads one CRLF-terminated line of at most MaxLine bytes. A longer
// line is answered with 500 and ends the session (nothing is buffered).
func (c *conn) line() (string, error) {
	var b []byte
	for {
		frag, err := c.r.ReadSlice('\n')
		if len(b)+len(frag) > MaxLine {
			c.reply("500 line too long")
			return "", errLineTooLong
		}
		b = append(b, frag...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
}

func (s *Server) session(nc net.Conn, isTLS bool) {
	c := &conn{c: nc, r: bufio.NewReader(nc), w: bufio.NewWriter(nc), tl: isTLS}
	c.reply("220 mailtest ESMTP ready")
	var from, user string
	var to []string
	authed := s.opts.User == ""
	for {
		l, err := c.line()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(l, " ")
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			lines := []string{"mailtest", "8BITMIME", "SIZE 10485760"}
			if s.opts.StartTLS && !c.tl {
				lines = append(lines, "STARTTLS")
			}
			if s.opts.User != "" {
				lines = append(lines, "AUTH PLAIN")
			}
			for i, x := range lines {
				sep := "-"
				if i == len(lines)-1 {
					sep = " "
				}
				c.reply("250%s%s", sep, x)
			}
		case "STARTTLS":
			if !s.opts.StartTLS || c.tl {
				c.reply("502 not supported")
				continue
			}
			c.reply("220 go ahead")
			tc := tls.Server(nc, s.tlsConf)
			if tc.HandshakeContext(s.ctx) != nil {
				return
			}
			nc = tc
			c = &conn{c: tc, r: bufio.NewReader(tc), w: bufio.NewWriter(tc), tl: true}
			from, to = "", nil
		case "AUTH":
			mech, resp, _ := strings.Cut(arg, " ")
			if !strings.EqualFold(mech, "PLAIN") || s.opts.User == "" {
				c.reply("504 unsupported mechanism")
				continue
			}
			if resp == "" {
				c.reply("334 ")
				if resp, err = c.line(); err != nil {
					return
				}
			}
			raw, err := base64.StdEncoding.DecodeString(resp)
			parts := strings.Split(string(raw), "\x00")
			if err != nil || len(parts) != 3 || parts[1] != s.opts.User || parts[2] != s.opts.Password {
				c.reply("535 authentication failed")
				continue
			}
			authed, user = true, parts[1]
			c.reply("235 authenticated")
		case "MAIL":
			if s.opts.RequireTLS && !c.tl {
				c.reply("530 must issue STARTTLS first")
				continue
			}
			if !authed {
				c.reply("530 authentication required")
				continue
			}
			from, to = addrArg(arg), nil
			c.reply("250 ok")
		case "RCPT":
			if from == "" {
				c.reply("503 need MAIL first")
				continue
			}
			to = append(to, addrArg(arg))
			c.reply("250 ok")
		case "DATA":
			if len(to) == 0 {
				c.reply("503 need RCPT first")
				continue
			}
			c.reply("354 end with .")
			var b strings.Builder
			for {
				l, err := c.line()
				if err != nil {
					return
				}
				if l == "." {
					break
				}
				if b.Len()+len(l) > maxData {
					c.reply("552 message too large")
					return
				}
				b.WriteString(strings.TrimPrefix(l, ".") + "\r\n") // dot-unstuffing
			}
			s.mu.Lock()
			code := 0
			if len(s.failures) > 0 {
				code, s.failures = s.failures[0], s.failures[1:]
			}
			s.mu.Unlock()
			if code != 0 {
				c.reply("%d injected failure", code)
				from, to = "", nil
				continue
			}
			m := parse(b.String())
			m.Time, m.From, m.To, m.TLS, m.User = time.Now().UTC(), from, to, c.tl, user
			s.mu.Lock()
			s.msgs = append(s.msgs, m)
			if keep := s.keep(); len(s.msgs) > keep {
				s.msgs = s.msgs[len(s.msgs)-keep:] // append reallocates, so memory stays O(keep)
			}
			s.mu.Unlock()
			select {
			case s.notify <- struct{}{}:
			default:
			}
			if s.opts.OnMessage != nil {
				s.opts.OnMessage(m)
			}
			c.reply("250 queued")
			if s.opts.DropAfterData {
				return
			}
			from, to = "", nil
		case "RSET":
			from, to = "", nil
			c.reply("250 ok")
		case "NOOP":
			c.reply("250 ok")
		case "QUIT":
			c.reply("221 bye")
			return
		default:
			c.reply("502 unrecognized command")
		}
	}
}

func addrArg(arg string) string {
	_, a, _ := strings.Cut(arg, ":")
	a = strings.TrimSpace(a)
	if i := strings.IndexByte(a, ' '); i >= 0 {
		a = a[:i]
	}
	return strings.Trim(a, "<>")
}

func parse(raw string) Message {
	m := Message{Raw: raw}
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return m
	}
	dec := new(mime.WordDecoder)
	if subj, err := dec.DecodeHeader(msg.Header.Get("Subject")); err == nil {
		m.Subject = subj
	}
	var body io.Reader = msg.Body
	if strings.EqualFold(msg.Header.Get("Content-Transfer-Encoding"), "quoted-printable") {
		body = quotedprintable.NewReader(body)
	}
	b, _ := io.ReadAll(body)
	m.Text = strings.ReplaceAll(string(b), "\r\n", "\n")
	return m
}

func selfSigned() (tls.Certificate, *x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mailtest"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool, nil
}
