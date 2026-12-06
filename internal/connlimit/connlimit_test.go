package connlimit

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// --- helpers ---------------------------------------------------------------

func listenTCP(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// echoServer serves l with an echo handler per connection and returns the
// server-side connections it accepted, in order.
type echoServer struct {
	mu    sync.Mutex
	conns []net.Conn
	done  chan struct{}
}

func startEcho(t *testing.T, l net.Listener) *echoServer {
	t.Helper()
	s := &echoServer{done: make(chan struct{})}
	go func() {
		defer close(s.done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		<-s.done
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.conns {
			_ = c.Close()
		}
	})
	return s
}

func (s *echoServer) conn(i int) net.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns[i]
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// mustEcho checks that c is served: a round trip through the echo server.
func mustEcho(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
}

// mustBeRefused checks that the server closed c without sending anything,
// and did so quickly (EOF or reset, not a timeout).
// mustBeRefusedDial dials addr and checks the connection is refused. The
// listener resets a refused connection right after accepting it; when the
// reset reaches the client before its connect completes, the dial itself
// fails with ECONNRESET, which is a refusal too.
func mustBeRefusedDial(t *testing.T, addr string) {
	t.Helper()
	var d net.Dialer
	c, err := d.DialContext(context.Background(), "tcp", addr)
	if errors.Is(err, syscall.ECONNRESET) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	mustBeRefused(t, c)
}

func mustBeRefused(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	n, err := c.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Fatalf("refused conn read n=%d err=%v, want closed", n, err)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("refused conn was not closed: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("refusal took %v", d)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// fakeListener hands out net.Pipe conns with chosen remote addresses, to test
// keying with addresses a loopback socket cannot have.
type fakeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newFakeListener() *fakeListener {
	return &fakeListener{ch: make(chan net.Conn), closed: make(chan struct{})}
}

func (f *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-f.ch:
		return c, nil
	case <-f.closed:
		return nil, net.ErrClosed
	}
}

func (f *fakeListener) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

type addrConn struct {
	net.Conn
	remote net.Addr
	closed atomic.Bool
}

func (c *addrConn) RemoteAddr() net.Addr { return c.remote }

func (c *addrConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// offer pushes a conn from ip into f and returns its server end.
func (f *fakeListener) offer(t *testing.T, ip string) *addrConn {
	t.Helper()
	srv, cli := net.Pipe()
	t.Cleanup(func() { _ = srv.Close(); _ = cli.Close() })
	c := &addrConn{Conn: srv, remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: 1234}}
	select {
	case f.ch <- c:
	case <-time.After(5 * time.Second):
		t.Fatal("offer: nobody accepting")
	}
	return c
}

// acceptAll runs Accept in a loop and sends every returned conn on a channel.
func acceptAll(t *testing.T, l *Listener) <-chan net.Conn {
	t.Helper()
	out := make(chan net.Conn, 100)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			out <- c
		}
	}()
	t.Cleanup(func() { _ = l.Close(); <-done })
	return out
}

func recv(t *testing.T, ch <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c := <-ch:
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no conn accepted")
		return nil
	}
}

// --- TCP tests --------------------------------------------------------------

func TestTotalCapRefusesNewConnsImmediately(t *testing.T) {
	t.Parallel()

	l := NewListener(listenTCP(t), 2, 100, nil)
	startEcho(t, l)
	addr := l.Addr().String()

	c1, c2 := dial(t, addr), dial(t, addr)
	mustEcho(t, c1)
	mustEcho(t, c2)
	if got := l.Open(); got != 2 {
		t.Fatalf("Open = %d, want 2", got)
	}

	mustBeRefusedDial(t, addr)
	if got := l.Refused(); got != 1 {
		t.Fatalf("Refused = %d, want 1", got)
	}
	if got := l.RefusedPerIP(); got != 0 {
		t.Fatalf("RefusedPerIP = %d, want 0", got)
	}
	// Existing connections are unaffected.
	mustEcho(t, c1)
	mustEcho(t, c2)
	if got := l.Open(); got != 2 {
		t.Fatalf("Open = %d, want 2", got)
	}
}

func TestPerIPCap(t *testing.T) {
	t.Parallel()

	l := NewListener(listenTCP(t), 100, 2, nil)
	startEcho(t, l)
	addr := l.Addr().String()

	c1, c2 := dial(t, addr), dial(t, addr)
	mustEcho(t, c1)
	mustEcho(t, c2)
	if got := l.PerIP("127.0.0.1"); got != 2 {
		t.Fatalf("PerIP = %d, want 2", got)
	}
	mustBeRefusedDial(t, addr)
	if l.Refused() != 1 || l.RefusedPerIP() != 1 {
		t.Fatalf("Refused = %d, RefusedPerIP = %d, want 1, 1", l.Refused(), l.RefusedPerIP())
	}
	mustEcho(t, c1)
}

func TestExemptBypassesPerIPButNotTotal(t *testing.T) {
	t.Parallel()

	_, lo, err := net.ParseCIDR("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	l := NewListener(listenTCP(t), 3, 1, ExemptNets([]*net.IPNet{lo}))
	startEcho(t, l)
	addr := l.Addr().String()

	for range 3 {
		mustEcho(t, dial(t, addr))
	}
	if got := l.PerIP("127.0.0.1"); got != 3 {
		t.Fatalf("PerIP = %d, want 3", got)
	}
	mustBeRefusedDial(t, addr)
	if l.Refused() != 1 || l.RefusedPerIP() != 0 {
		t.Fatalf("Refused = %d, RefusedPerIP = %d, want 1, 0", l.Refused(), l.RefusedPerIP())
	}
}

func TestCloseFreesSlotOnce(t *testing.T) {
	t.Parallel()

	l := NewListener(listenTCP(t), 2, 2, nil)
	s := startEcho(t, l)
	addr := l.Addr().String()

	c1, c2 := dial(t, addr), dial(t, addr)
	mustEcho(t, c1)
	mustEcho(t, c2)
	mustBeRefusedDial(t, addr)

	// Close the server side of the first conn twice: one slot frees up.
	sc := s.conn(0)
	if err := sc.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sc.Close(); err == nil {
		t.Fatal("second Close returned nil, want the underlying error")
	}
	if got := l.Open(); got != 1 {
		t.Fatalf("Open = %d after double Close, want 1", got)
	}
	if got := l.PerIP("127.0.0.1"); got != 1 {
		t.Fatalf("PerIP = %d, want 1", got)
	}

	c3 := dial(t, addr)
	mustEcho(t, c3)
	mustBeRefusedDial(t, addr)

	// A client-side close frees the slot too, once the server closes its end.
	_ = c2.Close()
	waitFor(t, "Open == 1", func() bool { return l.Open() == 1 })
	mustEcho(t, dial(t, addr))
	if got := l.Refused(); got != 2 {
		t.Fatalf("Refused = %d, want 2", got)
	}
}

// --- net/http ---------------------------------------------------------------

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
}

func get(ctx context.Context, c *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestHTTPServerKeepAlive(t *testing.T) {
	t.Parallel()

	l := NewListener(listenTCP(t), 1, 1, nil)
	srv := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	})
	url := "http://" + l.Addr().String() + "/"
	ctx := context.Background()

	c1 := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 1}}
	for i := range 5 {
		if body, err := get(ctx, c1, url); err != nil || body != "ok" {
			t.Fatalf("request %d: %q, %v", i, body, err)
		}
	}
	if got := l.Open(); got != 1 {
		t.Fatalf("Open = %d with one keep-alive conn, want 1", got)
	}

	// A second client gets its connection dropped while the first holds the
	// only slot.
	c2 := &http.Client{Transport: &http.Transport{}}
	if _, err := get(ctx, c2, url); err == nil {
		t.Fatal("second client got through, want refused")
	}
	if l.Refused() == 0 {
		t.Fatal("Refused = 0")
	}

	// Closing the idle keep-alive conn frees the slot.
	c1.CloseIdleConnections()
	waitFor(t, "Open == 0", func() bool { return l.Open() == 0 })
	if body, err := get(ctx, c2, url); err != nil || body != "ok" {
		t.Fatalf("second client after free slot: %q, %v", body, err)
	}
	c2.CloseIdleConnections()
	waitFor(t, "Open == 0", func() bool { return l.Open() == 0 })
}

func TestHTTPServerClosesAndHijacks(t *testing.T) {
	t.Parallel()

	l := NewListener(listenTCP(t), 10, 10, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/close", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "bye")
	})
	mux.HandleFunc("/hijack", func(w http.ResponseWriter, _ *http.Request) {
		c, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi")
		_ = buf.Flush()
		_ = c.Close()
		_ = c.Close()
	})
	srv := newHTTPServer(mux)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	})
	base := "http://" + l.Addr().String()
	ctx := context.Background()
	c := &http.Client{Transport: &http.Transport{}}
	defer c.CloseIdleConnections()

	for i := range 3 {
		if body, err := get(ctx, c, base+"/close"); err != nil || body != "bye" {
			t.Fatalf("close %d: %q, %v", i, body, err)
		}
		waitFor(t, "Open == 0 after server close", func() bool { return l.Open() == 0 })
		if body, err := get(ctx, c, base+"/hijack"); err != nil || body != "hi" {
			t.Fatalf("hijack %d: %q, %v", i, body, err)
		}
		waitFor(t, "Open == 0 after hijack", func() bool { return l.Open() == 0 })
	}
	if got := l.Refused(); got != 0 {
		t.Fatalf("Refused = %d, want 0", got)
	}
}

func TestHTTPServerShutdownReleasesIdle(t *testing.T) {
	t.Parallel()

	l := NewListener(listenTCP(t), 10, 10, nil)
	srv := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	url := "http://" + l.Addr().String() + "/"
	ctx := context.Background()
	for range 3 {
		c := &http.Client{Transport: &http.Transport{}}
		t.Cleanup(c.CloseIdleConnections)
		if _, err := get(ctx, c, url); err != nil {
			t.Fatal(err)
		}
	}
	if got := l.Open(); got != 3 {
		t.Fatalf("Open = %d, want 3", got)
	}
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		t.Fatal(err)
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve: %v", err)
	}
	if got := l.Open(); got != 0 {
		t.Fatalf("Open = %d after Shutdown, want 0", got)
	}
}

func TestTLSServer(t *testing.T) {
	t.Parallel()

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "secure")
	}))
	l := NewListener(ts.Listener, 1, 1, nil)
	ts.Listener = l
	ts.StartTLS() // wraps l in tls.NewListener
	t.Cleanup(ts.Close)
	ctx := context.Background()

	c1 := ts.Client()
	for i := range 3 {
		if body, err := get(ctx, c1, ts.URL); err != nil || body != "secure" {
			t.Fatalf("request %d: %q, %v", i, body, err)
		}
	}
	if got := l.Open(); got != 1 {
		t.Fatalf("Open = %d, want 1", got)
	}

	// A second TLS client is cut off during the handshake.
	tr2, ok := ts.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("unexpected transport type")
	}
	c2 := &http.Client{Transport: tr2.Clone()}
	if _, err := get(ctx, c2, ts.URL); err == nil {
		t.Fatal("second TLS client got through, want refused")
	}
	if l.Refused() == 0 {
		t.Fatal("Refused = 0")
	}

	// tls.Conn.Close closes our conn underneath: the slot is freed.
	c1.CloseIdleConnections()
	waitFor(t, "Open == 0", func() bool { return l.Open() == 0 })
	if body, err := get(ctx, c2, ts.URL); err != nil || body != "secure" {
		t.Fatalf("second client after free slot: %q, %v", body, err)
	}
	c2.CloseIdleConnections()
	waitFor(t, "Open == 0", func() bool { return l.Open() == 0 })
}

// --- stress -----------------------------------------------------------------

func TestConcurrentStress(t *testing.T) {
	t.Parallel()

	const (
		maxConns = 16
		workers  = 24
		perW     = 15
	)
	inner := listenTCP(t)
	l := NewListener(inner, maxConns, 1000, nil)
	var accepted, peak atomic.Int64
	var wg sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			if n := int64(l.Open()); n > peak.Load() {
				peak.Store(n)
			}
			wg.Go(func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
				_ = c.Close()
			})
		}
	}()
	addr := l.Addr().String()

	var served, refused atomic.Int64
	var cwg sync.WaitGroup
	for range workers {
		cwg.Go(func() {
			var d net.Dialer
			for range perW {
				c, err := d.DialContext(context.Background(), "tcp", addr)
				if errors.Is(err, syscall.ECONNRESET) { // reset before connect completed
					refused.Add(1)
					continue
				}
				if err != nil {
					t.Error(err)
					return
				}
				// RST on close: no TIME_WAIT, so repeated runs do not
				// exhaust ephemeral ports.
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				buf := make([]byte, 1)
				_, werr := c.Write([]byte{'x'})
				_, rerr := io.ReadFull(c, buf)
				var ne net.Error
				switch {
				case werr == nil && rerr == nil:
					served.Add(1)
				case errors.As(rerr, &ne) && ne.Timeout():
					t.Errorf("conn neither served nor refused: %v", rerr)
				default:
					refused.Add(1)
				}
				_ = c.Close()
			}
		})
	}
	cwg.Wait()
	_ = l.Close()
	<-acceptDone
	wg.Wait()

	total := int64(workers * perW)
	if served.Load()+refused.Load() != total {
		t.Fatalf("served %d + refused %d != %d", served.Load(), refused.Load(), total)
	}
	if got := accepted.Load() + int64(l.Refused()); got != total { //nolint:gosec // small test counts
		t.Fatalf("accepted %d + Refused %d != %d", accepted.Load(), l.Refused(), total)
	}
	if peak.Load() > maxConns {
		t.Fatalf("peak Open = %d > %d", peak.Load(), maxConns)
	}
	if got := l.Open(); got != 0 {
		t.Fatalf("Open = %d after all closed, want 0", got)
	}
	if got := len(l.byKey); got != 0 {
		t.Fatalf("byKey has %d entries after all closed", got)
	}
}

// --- keying and fake-listener tests ------------------------------------------

func TestIPKey(t *testing.T) {
	t.Parallel()

	cases := []struct{ ip, want string }{
		{"192.0.2.7", "192.0.2.7"},
		{"::ffff:192.0.2.7", "192.0.2.7"},
		{"2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64"},
		{"2001:db8:1:2::1", "2001:db8:1:2::/64"},
		{"2001:db8:1:3::1", "2001:db8:1:3::/64"},
		{"::1", "::/64"},
	}
	for _, tc := range cases {
		if got := ipKey(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("ipKey(%s) = %q, want %q", tc.ip, got, tc.want)
		}
	}
	if got := ipKey(nil); got != "" {
		t.Errorf("ipKey(nil) = %q", got)
	}
}

func TestPerIPKeysAreIndependentAndIPv6Slash64(t *testing.T) {
	t.Parallel()

	f := newFakeListener()
	l := NewListener(f, 100, 1, nil)
	out := acceptAll(t, l)
	admit := func(ip string) net.Conn {
		t.Helper()
		f.offer(t, ip)
		return recv(t, out)
	}

	a := admit("192.0.2.1")
	admit("192.0.2.2")
	admit("2001:db8::1")

	// Same IPv4 and same IPv6 /64 are refused.
	r1 := f.offer(t, "192.0.2.1")
	r2 := f.offer(t, "2001:db8::ffff:1")
	waitFor(t, "refusals", func() bool { return l.Refused() == 2 })
	if !r1.closed.Load() || !r2.closed.Load() {
		t.Fatal("refused conns not closed")
	}
	// A different /64 is fine.
	admit("2001:db8:0:1::1")

	if l.PerIP("192.0.2.1") != 1 || l.PerIP("2001:db8::42") != 1 || l.PerIP("bogus") != 0 {
		t.Fatalf("PerIP counts wrong: %d %d", l.PerIP("192.0.2.1"), l.PerIP("2001:db8::42"))
	}
	if got := l.Open(); got != 4 {
		t.Fatalf("Open = %d, want 4", got)
	}
	_ = a.Close()
	admit("192.0.2.1")
}

func TestUnknownRemoteAddrCountsOnlyTotal(t *testing.T) {
	t.Parallel()

	srv, cli := net.Pipe() // pipe addresses have no IP
	t.Cleanup(func() { _ = srv.Close(); _ = cli.Close() })
	l := NewListener(newFakeListener(), 1, 1, nil)
	c, _ := l.admit(srv)
	if c == nil {
		t.Fatal("pipe conn refused")
	}
	srv2, cli2 := net.Pipe()
	t.Cleanup(func() { _ = srv2.Close(); _ = cli2.Close() })
	if wc, _ := l.admit(srv2); wc != nil {
		t.Fatal("total cap not applied to address-less conn")
	}
	_ = c.Close()
	if got := l.Open(); got != 0 {
		t.Fatalf("Open = %d", got)
	}
}

func TestZeroCapsMeanUnlimited(t *testing.T) {
	t.Parallel()

	l := NewListener(newFakeListener(), 0, 0, nil)
	for i := range 50 {
		srv, cli := net.Pipe()
		t.Cleanup(func() { _ = srv.Close(); _ = cli.Close() })
		c := &addrConn{Conn: srv, remote: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}}
		if wc, _ := l.admit(c); wc == nil {
			t.Fatalf("conn %d refused with no caps", i)
		}
	}
	if l.Open() != 50 || l.PerIP("192.0.2.1") != 50 {
		t.Fatalf("Open = %d, PerIP = %d", l.Open(), l.PerIP("192.0.2.1"))
	}
}

func TestAcceptErrorPassesThrough(t *testing.T) {
	t.Parallel()

	f := newFakeListener()
	l := NewListener(f, 1, 1, nil)
	_ = l.Close()
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
}

func TestExemptNets(t *testing.T) {
	t.Parallel()

	if ExemptNets(nil) != nil {
		t.Fatal("ExemptNets(nil) != nil")
	}
	_, n, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	ex := ExemptNets([]*net.IPNet{n})
	if !ex(net.ParseIP("10.1.2.3")) || ex(net.ParseIP("11.1.2.3")) {
		t.Fatal("ExemptNets matches wrongly")
	}
}

// At the total cap, Evict may free a slot for the new connection; it is
// not consulted for the per-IP cap, and a failed eviction still refuses.
func TestEvictMakesRoomAtTotalCap(t *testing.T) {
	t.Parallel()

	l := NewListener(listenTCP(t), 2, 10, nil)
	var calls atomic.Int32
	var srv atomic.Pointer[echoServer]
	l.Evict = func() bool { // set before Accept runs
		if calls.Add(1) > 1 {
			return false
		}
		return srv.Load().conn(0).Close() == nil // frees c1's slot synchronously
	}
	srv.Store(startEcho(t, l))
	addr := l.Addr().String()
	c1 := dial(t, addr)
	mustEcho(t, c1)
	mustEcho(t, dial(t, addr))
	mustEcho(t, dial(t, addr))
	if l.Evicted() != 1 || l.Refused() != 0 || l.Open() != 2 {
		t.Fatalf("evicted %d refused %d open %d", l.Evicted(), l.Refused(), l.Open())
	}
	mustBeRefusedDial(t, addr) // Evict finds nothing this time
	if calls.Load() != 2 || l.Refused() != 1 {
		t.Fatalf("calls %d refused %d", calls.Load(), l.Refused())
	}

	p := NewListener(listenTCP(t), 10, 1, nil)
	p.Evict = func() bool { t.Error("Evict called for the per-IP cap"); return false }
	startEcho(t, p)
	mustEcho(t, dial(t, p.Addr().String()))
	mustBeRefusedDial(t, p.Addr().String())
	if p.RefusedPerIP() != 1 {
		t.Fatalf("per-IP refusals %d", p.RefusedPerIP())
	}
}
