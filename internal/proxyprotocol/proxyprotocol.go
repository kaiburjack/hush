// Package proxyprotocol accepts the PROXY protocol (v1 and v2, as sent by
// L4 load balancers such as HAProxy in TCP mode or AWS NLB) on a listener.
//
// The header precedes everything else on the connection (TCP, then PROXY,
// then TLS, then HTTP). Parsing is done by github.com/pires/go-proxyproto;
// this package decides, per connection and by the TCP peer address, whether
// a header is honoured:
//
//   - From a trusted peer (a load balancer) a header is honoured, and
//     required when Config.Required is set (a connection without one is
//     closed). The connection's RemoteAddr becomes the header's source
//     address; a LOCAL command (the balancer's own health check) or an
//     UNKNOWN/unspecified family keeps the peer address.
//   - From any other peer a header is a spoofing attempt: the connection is
//     closed. Without one, the connection is served as usual.
//
// A trusted peer's header is read lazily, on the first RemoteAddr, Read or
// Write (net/http asks for RemoteAddr first, in the connection's own
// goroutine), so Accept never blocks on a slow peer. It must arrive within
// Config.HeaderTimeout; afterwards the read deadline is restored to the one
// the caller set (none, normally), so net/http's own timeouts apply as
// usual. An untrusted peer's first bytes are only checked for a PROXY
// signature, never parsed, under the caller's read deadline (net/http's
// read_header_timeout or TLS handshake deadline). Malformed, oversized or
// truncated headers close the connection.
package proxyprotocol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"github.com/pires/go-proxyproto/tlvparse"

	"github.com/HBTGmbH/hush/internal/logging"
)

// Config configures a Listener.
type Config struct {
	// Trusted reports whether a TCP peer may send a PROXY header (the load
	// balancers). Required.
	Trusted func(net.IP) bool
	// Required: a trusted peer must send a header (else the connection is
	// closed). Otherwise a header is optional (e.g. for health checks that
	// send none).
	Required bool
	// HeaderTimeout bounds receiving a trusted peer's header after the
	// first read attempt (> 0).
	HeaderTimeout time.Duration
	// Admit, when set, is called once a trusted peer's header has named the
	// client, with the accepted (inner) connection and the client address.
	// Returning false closes the connection (the per-IP connection cap,
	// connlimit.Rekey).
	Admit func(inner net.Conn, client net.IP) bool
}

// Errors a connection fails with (its Read and Write return them).
var (
	// ErrUntrusted: a peer not in Trusted sent a PROXY header.
	ErrUntrusted = errors.New("proxyprotocol: PROXY header from an untrusted peer")
	// ErrMissing: a trusted peer sent no header although one is required.
	ErrMissing = errors.New("proxyprotocol: no PROXY header from a trusted peer")
	// ErrOverCap: the client named by the header is at its connection cap.
	ErrOverCap = errors.New("proxyprotocol: client over the per-IP connection cap")
)

// Listener wraps a net.Listener; its connections are *Conn.
type Listener struct {
	net.Listener
	cfg Config
}

// NewListener wraps inner. cfg.Trusted must be set and cfg.HeaderTimeout
// positive.
func NewListener(inner net.Listener, cfg Config) *Listener {
	return &Listener{Listener: inner, cfg: cfg}
}

// Accept returns the next connection, wrapped. It does no I/O.
func (l *Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	pc := &Conn{Conn: c, cfg: &l.cfg, peer: c.RemoteAddr()}
	if ip := addrIP(pc.peer); ip != nil && l.cfg.Trusted != nil {
		pc.trusted = l.cfg.Trusted(ip)
	}
	pc.br = bufio.NewReaderSize(c, readBufferSize)
	return pc, nil
}

// readBufferSize holds a whole v1 header line (at most 107 bytes), which
// the parser needs in one read, and a typical v2 header.
const readBufferSize = 256

// Conn is an accepted connection whose PROXY header (if any) is processed
// on first use.
type Conn struct {
	net.Conn // the accepted connection (its RemoteAddr is the TCP peer)
	cfg      *Config
	peer     net.Addr
	trusted  bool

	// readDeadline is the deadline the caller last set (time.Time), restored
	// after the header has been read.
	readDeadline atomic.Value

	once      sync.Once
	err       error         // header outcome; set once
	remote    net.Addr      // the client (header source or peer); set once
	clientTLS bool          // a trusted header's PP2_TYPE_SSL client flag; set once
	br        *bufio.Reader // until drained (then nil; only Read touches it after once)
}

// handshake processes the header once. On failure the connection is
// closed (with an RST) and every Read and Write returns the error.
func (c *Conn) handshake() error {
	c.once.Do(func() {
		c.remote = c.peer
		if c.trusted {
			c.err = c.readTrusted()
		} else {
			c.err = c.checkUntrusted()
		}
		if c.err != nil {
			logFailure(c.trusted, c.err)
			abort(c.Conn)
		}
	})
	return c.err
}

// withHeaderDeadline runs fn under a read deadline of HeaderTimeout (or the
// caller's earlier one) and restores the caller's deadline afterwards.
func (c *Conn) withHeaderDeadline(fn func() error) error {
	stored, _ := c.readDeadline.Load().(time.Time)
	dl := time.Now().Add(c.cfg.HeaderTimeout)
	if !stored.IsZero() && stored.Before(dl) {
		dl = stored
	}
	if err := c.Conn.SetReadDeadline(dl); err != nil {
		return err
	}
	err := fn()
	stored, _ = c.readDeadline.Load().(time.Time)
	if rerr := c.Conn.SetReadDeadline(stored); err == nil {
		err = rerr
	}
	return err
}

// readTrusted reads and applies a trusted peer's header.
func (c *Conn) readTrusted() error {
	var h *proxyproto.Header
	err := c.withHeaderDeadline(func() error {
		var rerr error
		h, rerr = proxyproto.Read(c.br)
		return rerr
	})
	switch {
	case errors.Is(err, proxyproto.ErrNoProxyProtocol):
		if c.cfg.Required {
			return ErrMissing
		}
		if b, _ := c.br.Peek(c.br.Buffered()); partialSignature(b) {
			return errTruncated // the start of a header, then EOF
		}
		return nil // optional: served with the peer address
	case err != nil:
		return fmt.Errorf("proxyprotocol: %w", err)
	}
	if h.Command.IsLocal() {
		return nil // the balancer's own connection (health check)
	}
	src, ok := h.SourceAddr.(*net.TCPAddr)
	if !ok || src.IP == nil || !h.TransportProtocol.IsStream() || h.TransportProtocol.IsUnix() {
		return nil // UNKNOWN / unspecified / non-TCP family: keep the peer
	}
	tlvs, err := h.TLVs()
	if err != nil {
		return fmt.Errorf("proxyprotocol: %w", err)
	}
	if c.cfg.Admit != nil && !c.cfg.Admit(c.Conn, src.IP) {
		return ErrOverCap
	}
	c.remote = src
	// A well-formed PP2_TYPE_SSL (with the TLS version when the client-SSL
	// flag is set) saying the client used TLS.
	if ssl, found := tlvparse.FindSSL(tlvs); found {
		c.clientTLS = ssl.ClientSSL()
	}
	return nil
}

var errTruncated = errors.New("proxyprotocol: truncated PROXY header")

// partialSignature reports whether b is a proper prefix of a PROXY
// signature.
func partialSignature(b []byte) bool {
	for _, sig := range [][]byte{proxyproto.SIGV1, proxyproto.SIGV2} {
		if len(b) > 0 && len(b) < len(sig) && bytes.HasPrefix(sig, b) {
			return true
		}
	}
	return false
}

// checkUntrusted rejects a PROXY signature from an untrusted peer without
// parsing the header. It reads under the caller's deadline (net/http sets
// one before its first read), or HeaderTimeout if there is none.
func (c *Conn) checkUntrusted() error {
	check := func() error {
		b, err := c.br.Peek(1)
		switch {
		case errors.Is(err, io.EOF):
			return nil // the next Read reports it
		case err != nil:
			return fmt.Errorf("proxyprotocol: %w", err)
		}
		var sig []byte
		switch b[0] {
		case proxyproto.SIGV1[0]:
			sig = proxyproto.SIGV1
		case proxyproto.SIGV2[0]:
			sig = proxyproto.SIGV2
		default:
			return nil
		}
		b, err = c.br.Peek(len(sig))
		if bytes.Equal(b, sig) {
			return ErrUntrusted
		}
		if err != nil && bytes.HasPrefix(sig, b) && !errors.Is(err, io.EOF) {
			return fmt.Errorf("proxyprotocol: %w", err) // a stalled signature
		}
		return nil
	}
	if stored, _ := c.readDeadline.Load().(time.Time); !stored.IsZero() {
		return check()
	}
	return c.withHeaderDeadline(check)
}

// Read reads after the header.
func (c *Conn) Read(b []byte) (int, error) {
	if err := c.handshake(); err != nil {
		return 0, err
	}
	if br := c.br; br != nil {
		if br.Buffered() > 0 {
			n, err := br.Read(b)
			if br.Buffered() == 0 {
				c.br = nil
			}
			return n, err
		}
		c.br = nil
	}
	return c.Conn.Read(b)
}

// Write writes once a trusted peer's header has been processed (an
// untrusted peer's connection writes straight away; it fails once the
// connection was rejected).
func (c *Conn) Write(b []byte) (int, error) {
	if c.trusted {
		if err := c.handshake(); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(b)
}

// ReadFrom keeps the underlying connection's sendfile/splice fast path.
func (c *Conn) ReadFrom(r io.Reader) (int64, error) {
	if c.trusted {
		if err := c.handshake(); err != nil {
			return 0, err
		}
	}
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(struct{ io.Writer }{c.Conn}, r)
}

// CloseWrite forwards to the underlying connection.
func (c *Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// RemoteAddr returns the client address: for a trusted peer, the header's
// source address (processing the header first); otherwise the TCP peer.
// If the header failed, it is the TCP peer (and the connection is closed).
func (c *Conn) RemoteAddr() net.Addr {
	if !c.trusted {
		return c.peer
	}
	_ = c.handshake()
	return c.remote
}

// PeerAddr returns the TCP peer (the load balancer for proxied
// connections). It never blocks.
func (c *Conn) PeerAddr() net.Addr { return c.peer }

// Trusted reports whether the TCP peer is a trusted load balancer.
func (c *Conn) Trusted() bool { return c.trusted }

// ClientTLS reports whether a trusted load balancer's header said that the
// client connection used TLS (v2 PP2_TYPE_SSL with the client-SSL flag).
func (c *Conn) ClientTLS() bool {
	return c.trusted && c.handshake() == nil && c.clientTLS
}

// SetDeadline remembers the read deadline (restored after the header).
func (c *Conn) SetDeadline(t time.Time) error {
	c.readDeadline.Store(t)
	return c.Conn.SetDeadline(t)
}

// SetReadDeadline remembers the deadline (restored after the header).
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Store(t)
	return c.Conn.SetReadDeadline(t)
}

// Unwrap returns the accepted connection.
func (c *Conn) Unwrap() net.Conn { return c.Conn }

// ---- request context ----

type connKey struct{}

// ConnContext is an http.Server.ConnContext that makes the connection
// available to FromContext and ClientTLS. It does no I/O.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if pc := Unwrap(c); pc != nil {
		return context.WithValue(ctx, connKey{}, pc)
	}
	return ctx
}

// FromContext returns the request's PROXY protocol connection (set by
// ConnContext), or nil.
func FromContext(ctx context.Context) *Conn {
	pc, _ := ctx.Value(connKey{}).(*Conn)
	return pc
}

// ClientTLS reports whether ctx's connection came from a trusted load
// balancer that said the client used TLS.
func ClientTLS(ctx context.Context) bool {
	pc := FromContext(ctx)
	return pc != nil && pc.ClientTLS()
}

// Unwrap returns the *Conn under c (through a TLS layer), or nil.
func Unwrap(c net.Conn) *Conn {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	pc, _ := c.(*Conn)
	return pc
}

// ---- helpers ----

func addrIP(a net.Addr) net.IP {
	if ta, ok := a.(*net.TCPAddr); ok {
		return ta.IP
	}
	return nil
}

// abort closes c with an RST (linger 0): no response, no TIME_WAIT.
func abort(c net.Conn) {
	for u := c; u != nil; {
		if lc, ok := u.(interface{ SetLinger(int) error }); ok {
			_ = lc.SetLinger(0)
			break
		}
		uw, ok := u.(interface{ Unwrap() net.Conn })
		if !ok {
			break
		}
		u = uw.Unwrap()
	}
	_ = c.Close()
}

// Failures are logged at Debug, sampled, and never with addresses.
var (
	untrustedLog = &logging.Sampler{Interval: time.Minute}
	trustedLog   = &logging.Sampler{Interval: time.Minute}
)

func logFailure(trusted bool, err error) {
	s, msg := trustedLog, "proxy protocol: connection from a trusted load balancer closed"
	if !trusted {
		s, msg = untrustedLog, "proxy protocol: connection from an untrusted peer closed"
	}
	if ok, n := s.Allow(time.Now()); ok {
		slog.Debug(msg, "reason", reason(err), "suppressed", n)
	}
}

// reason describes a failure without the addresses a network error carries.
func reason(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, ErrUntrusted):
		return "PROXY header from an untrusted peer"
	case errors.Is(err, ErrMissing):
		return "no PROXY header"
	case errors.Is(err, ErrOverCap):
		return "client over the per-IP connection cap"
	case errors.As(err, &ne) && ne.Timeout():
		return "header timeout"
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, new(*net.OpError)):
		return "connection closed or reset during the header"
	}
	return "malformed or oversized PROXY header"
}
