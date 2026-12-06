// Package connlimit caps the number of open connections an HTTP server
// accepts, both in total and per client address.
//
// The Listener wraps a net.Listener. A connection that would exceed a cap is
// closed straight away (with an RST, no response) and Accept moves on to the
// next one; Accept never fails because of a cap and never waits for a slot.
// At the total cap, an Evict callback may first make room by closing an idle
// keep-alive connection, so idle sockets cannot lock new clients out.
// Accepted connections are counted until their Close, which is idempotent, so
// the counts stay exact when net/http hijacks a connection, closes it itself,
// or wraps it in a tls.Conn that closes it underneath.
package connlimit

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// Listener is a net.Listener that enforces connection caps. Create it with
// NewListener.
type Listener struct {
	inner  net.Listener
	max    int
	perIP  int
	exempt func(net.IP) bool

	mu    sync.Mutex
	open  int
	byKey map[string]int

	refused      atomic.Uint64
	refusedPerIP atomic.Uint64

	// Evict, when set, is called when a new connection finds the total cap
	// reached; it may close an idle keep-alive connection to make room
	// (synchronously: its slot must be free when it returns) and reports
	// whether it did. Set it before Accept is first called.
	Evict   func() bool
	evicted atomic.Uint64
}

// NewListener wraps inner. maxConns caps the open connections in total and perIP
// the open connections per client (keyed by IPv4 address or IPv6 /64); a
// value <= 0 disables that cap. Clients for which exempt returns true are not
// subject to the per-IP cap (meant for trusted reverse proxies) but still
// count towards maxConns. exempt may be nil.
func NewListener(inner net.Listener, maxConns, perIP int, exempt func(net.IP) bool) *Listener {
	return &Listener{
		inner:  inner,
		max:    maxConns,
		perIP:  perIP,
		exempt: exempt,
		byKey:  make(map[string]int),
	}
}

// ExemptNets returns an exempt func for NewListener that matches any of nets.
func ExemptNets(nets []*net.IPNet) func(net.IP) bool {
	if len(nets) == 0 {
		return nil
	}
	return func(ip net.IP) bool {
		for _, n := range nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
}

// Accept returns the next connection within the caps. Connections over a cap
// are closed and skipped. Errors come only from the inner listener.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}
		wc, full := l.admit(c)
		if wc == nil && full && l.Evict != nil && l.Evict() {
			l.evicted.Add(1)
			wc, full = l.admit(c)
		}
		if wc != nil {
			return wc, nil
		}
		if full {
			l.refused.Add(1)
		}
		refuse(c)
	}
}

// admit counts c and returns it wrapped, or returns nil when c is over a
// cap (full: the total cap, which eviction may free; the per-IP cap is
// checked first and counted here).
func (l *Listener) admit(c net.Conn) (_ net.Conn, full bool) {
	ip := remoteIP(c.RemoteAddr())
	key := ipKey(ip)
	// Unknown addresses (e.g. unix sockets) and exempt clients only count
	// towards the total.
	checkPerIP := l.perIP > 0 && key != "" && (l.exempt == nil || !l.exempt(ip))

	l.mu.Lock()
	defer l.mu.Unlock()
	if checkPerIP && l.byKey[key] >= l.perIP {
		l.refused.Add(1)
		l.refusedPerIP.Add(1)
		return nil, false
	}
	if l.max > 0 && l.open >= l.max {
		return nil, true
	}
	l.open++
	l.byKey[key]++
	return &conn{Conn: c, l: l, key: key}, false
}

// Evicted returns how many idle connections Evict closed to admit new ones.
func (l *Listener) Evicted() uint64 { return l.evicted.Load() }

// Rekey moves c, a connection returned by a Listener's Accept, from its
// peer's per-IP count to ip's: the client named by a PROXY protocol header,
// whose TCP peer is the load balancer. The per-IP cap applies to ip unless
// ip is exempt. Rekey reports false, leaving the counts unchanged, when ip
// is at the cap (counted in Refused and RefusedPerIP); the caller then
// closes c. A connection that did not come from a Listener, or is already
// closed, is left as is (true).
func Rekey(c net.Conn, ip net.IP) bool {
	lc, ok := c.(*conn)
	if !ok {
		return true
	}
	return lc.l.rekey(lc, ip)
}

func (l *Listener) rekey(c *conn, ip net.IP) bool {
	key := ipKey(ip)
	checkPerIP := l.perIP > 0 && key != "" && (l.exempt == nil || !l.exempt(ip))
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.closed || key == c.key {
		return true
	}
	if checkPerIP && l.byKey[key] >= l.perIP {
		l.refused.Add(1)
		l.refusedPerIP.Add(1)
		return false
	}
	l.decKey(c.key)
	l.byKey[key]++
	c.key = key
	return true
}

func (l *Listener) release(c *conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c.closed = true
	l.open--
	l.decKey(c.key)
}

// decKey decrements key's count (l.mu held).
func (l *Listener) decKey(key string) {
	if n := l.byKey[key] - 1; n > 0 {
		l.byKey[key] = n
	} else {
		delete(l.byKey, key)
	}
}

// refuse drops c without a response. Linger 0 makes the close an RST, so no
// socket is left in TIME_WAIT on our side and the client fails fast.
func refuse(c net.Conn) {
	if lc, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = lc.SetLinger(0)
	}
	_ = c.Close()
}

// Close closes the inner listener. Open connections stay counted until they
// are closed.
func (l *Listener) Close() error { return l.inner.Close() }

// Addr returns the inner listener's address.
func (l *Listener) Addr() net.Addr { return l.inner.Addr() }

// Open returns the number of accepted connections not yet closed.
func (l *Listener) Open() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open
}

// Refused returns how many connections were closed for exceeding a cap.
func (l *Listener) Refused() uint64 { return l.refused.Load() }

// RefusedPerIP returns how many of Refused were over the per-IP cap (as
// opposed to the total cap).
func (l *Listener) RefusedPerIP() uint64 { return l.refusedPerIP.Load() }

// PerIP returns the open connections counted for ip's key (its IPv4 address
// or IPv6 /64). It returns 0 for an unparsable ip.
func (l *Listener) PerIP(ip string) int {
	key := ipKey(net.ParseIP(ip))
	if key == "" {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.byKey[key]
}

// Max returns the total cap (<= 0: none).
func (l *Listener) Max() int { return l.max }

// PerIPMax returns the per-IP cap (<= 0: none).
func (l *Listener) PerIPMax() int { return l.perIP }

func remoteIP(a net.Addr) net.IP {
	switch a := a.(type) {
	case *net.TCPAddr:
		return a.IP
	case nil:
		return nil
	default:
		host, _, err := net.SplitHostPort(a.String())
		if err != nil {
			return nil
		}
		return net.ParseIP(host)
	}
}

var v6Mask = net.CIDRMask(64, 128)

// ipKey returns the per-IP accounting key: the IPv4 address (IPv4-mapped
// IPv6 included) or the IPv6 /64 prefix; "" when ip is nil or invalid.
func ipKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if len(ip) != net.IPv6len {
		return ""
	}
	return ip.Mask(v6Mask).String() + "/64"
}

// conn decrements its listener's counts exactly once, on the first Close.
type conn struct {
	net.Conn
	l    *Listener
	once sync.Once
	// key and closed are guarded by l.mu (Rekey may move the connection).
	key    string
	closed bool
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.l.release(c) })
	return err
}

// Unwrap returns the underlying connection.
func (c *conn) Unwrap() net.Conn { return c.Conn }

// CloseWrite forwards to the underlying connection (net/http uses it for a
// graceful close of *net.TCPConn).
func (c *conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// ReadFrom forwards to the underlying connection so net/http keeps the
// sendfile/splice fast path.
func (c *conn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(struct{ io.Writer }{c.Conn}, r)
}
