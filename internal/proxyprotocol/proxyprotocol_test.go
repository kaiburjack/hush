package proxyprotocol

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"github.com/pires/go-proxyproto/tlvparse"

	"github.com/HBTGmbH/hush/internal/connlimit"
)

var loopback = func(ip net.IP) bool { return ip.IsLoopback() }

type testServer struct {
	addr string
	pool *x509.CertPool // set with TLS
}

// newServer serves on 127.0.0.1 through a PROXY listener (optionally over
// a connlimit listener and TLS). The handler answers
// "<RemoteAddr> tls=<r.TLS != nil> clienttls=<ClientTLS>".
func newServer(t *testing.T, cfg Config, withTLS bool, wrap func(net.Listener) net.Listener) testServer {
	t.Helper()
	inner, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if wrap != nil {
		inner = wrap(inner)
	}
	var ln net.Listener = NewListener(inner, cfg)
	ts := testServer{addr: inner.Addr().String()}
	hs := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprintf(w, "%s tls=%v clienttls=%v", r.RemoteAddr, r.TLS != nil, ClientTLS(r.Context())) //nolint:gosec // G705: a text/plain test response with the peer address, not HTML
		}),
		ReadHeaderTimeout: 10 * time.Second, // longer than any HeaderTimeout here: must not matter
		ConnContext:       ConnContext,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	if withTLS {
		cert, pool := selfSigned(t)
		ts.pool = pool
		hs.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		ln = tls.NewListener(ln, hs.TLSConfig)
	}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() { _ = hs.Close() })
	return ts
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pp test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: c}, pool
}

// header formats a PROXY header (v1 or v2) for src.
func header(t *testing.T, version byte, src string, tlvs ...proxyproto.TLV) []byte {
	t.Helper()
	sa := net.TCPAddrFromAddrPort(netip.MustParseAddrPort(src))
	da := &net.TCPAddr{IP: net.ParseIP("10.9.9.9"), Port: 443}
	if sa.IP.To4() == nil {
		da = &net.TCPAddr{IP: net.ParseIP("2001:db8::9"), Port: 443}
	}
	h := proxyproto.HeaderProxyFromAddrs(version, sa, da)
	if len(tlvs) > 0 {
		if err := h.SetTLVs(tlvs); err != nil {
			t.Fatal(err)
		}
	}
	b, err := h.Format()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sslTLV is a PP2_TYPE_SSL TLV with the client-SSL flag and the TLS
// version sub-TLV (as HAProxy sends it; the version is mandatory then).
func sslTLV(t *testing.T) proxyproto.TLV {
	t.Helper()
	tlv, err := tlvparse.PP2SSL{Client: tlvparse.PP2_BITFIELD_CLIENT_SSL,
		TLV: []proxyproto.TLV{{Type: proxyproto.PP2_SUBTYPE_SSL_VERSION, Value: []byte("TLSv1.3")}}}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return tlv
}

// dial connects, retrying briefly when the accept backlog (somaxconn, 128
// on macOS) overflows under a parallel -race run.
func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	var c net.Conn
	var err error
	for range 20 {
		if c, err = (&net.Dialer{}).DialContext(t.Context(), "tcp", addr); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

// get writes prefix, then one GET, and returns the body.
func get(t *testing.T, ts testServer, prefix []byte) (string, error) {
	t.Helper()
	c := dial(t, ts.addr)
	if len(prefix) > 0 {
		if _, err := c.Write(prefix); err != nil {
			return "", err
		}
	}
	var rw io.ReadWriter = c
	if ts.pool != nil {
		tc := tls.Client(c, &tls.Config{RootCAs: ts.pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(t.Context()); err != nil {
			return "", err
		}
		rw = tc
	}
	if _, err := io.WriteString(rw, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		return "", err
	}
	res, err := http.ReadResponse(bufio.NewReader(rw), nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	return string(b), err
}

func wantBody(t *testing.T, ts testServer, prefix []byte, want string) {
	t.Helper()
	got, err := get(t, ts, prefix)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if !strings.HasPrefix(got, want) {
		t.Fatalf("got %q, want prefix %q", got, want)
	}
}

// wantClosed: the connection is closed without any response.
func wantClosed(t *testing.T, ts testServer, prefix []byte) {
	t.Helper()
	if got, err := get(t, ts, prefix); err == nil {
		t.Fatalf("served (%q), want the connection closed", got)
	}
}

func TestTrustedHeaderSetsRemoteAddr(t *testing.T) {
	t.Parallel()

	ts := newServer(t, Config{Trusted: loopback, Required: true, HeaderTimeout: time.Second}, false, nil)
	wantBody(t, ts, header(t, 1, "203.0.113.7:4000"), "203.0.113.7:4000 tls=false clienttls=false")
	wantBody(t, ts, header(t, 2, "198.51.100.8:4001"), "198.51.100.8:4001 tls=false")
	wantBody(t, ts, header(t, 1, "[2001:db8::7]:4002"), "[2001:db8::7]:4002 ")
	wantBody(t, ts, header(t, 2, "[2001:db8::8]:4003"), "[2001:db8::8]:4003 ")
	// The client-SSL TLV marks the request as HTTPS.
	wantBody(t, ts, header(t, 2, "198.51.100.9:4004", sslTLV(t)), "198.51.100.9:4004 tls=false clienttls=true")
	// A TLS TLV without the client-SSL flag does not.
	noSSL, err := tlvparse.PP2SSL{}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	wantBody(t, ts, header(t, 2, "198.51.100.9:4005", noSSL), "198.51.100.9:4005 tls=false clienttls=false")
}

func TestRequiredAndOptional(t *testing.T) {
	t.Parallel()

	req := newServer(t, Config{Trusted: loopback, Required: true, HeaderTimeout: time.Second}, false, nil)
	wantClosed(t, req, nil)
	opt := newServer(t, Config{Trusted: loopback, Required: false, HeaderTimeout: time.Second}, false, nil)
	wantBody(t, opt, nil, "127.0.0.1:")
	wantBody(t, opt, header(t, 2, "203.0.113.1:1"), "203.0.113.1:1 ")
}

func TestLocalAndUnknownKeepPeer(t *testing.T) {
	t.Parallel()

	ts := newServer(t, Config{Trusted: loopback, Required: true, HeaderTimeout: time.Second}, false, nil)
	local := (&proxyproto.Header{Version: 2, Command: proxyproto.LOCAL, TransportProtocol: proxyproto.UNSPEC})
	b, err := local.Format()
	if err != nil {
		t.Fatal(err)
	}
	wantBody(t, ts, b, "127.0.0.1:")
	// LOCAL with (informational) addresses still keeps the peer.
	withAddrs := header(t, 2, "203.0.113.5:9")
	withAddrs[12] = 0x20 // version 2, LOCAL
	wantBody(t, ts, withAddrs, "127.0.0.1:")
	wantBody(t, ts, []byte("PROXY UNKNOWN\r\n"), "127.0.0.1:")
	wantBody(t, ts, []byte("PROXY UNKNOWN ffff::1 ffff::2 1 2\r\n"), "127.0.0.1:")
}

func TestUntrustedPeer(t *testing.T) {
	t.Parallel()

	nobody := func(net.IP) bool { return false }
	ts := newServer(t, Config{Trusted: nobody, Required: true, HeaderTimeout: time.Second}, false, nil)
	wantBody(t, ts, nil, "127.0.0.1:") // a direct client works as before
	wantClosed(t, ts, header(t, 1, "203.0.113.7:1"))
	wantClosed(t, ts, header(t, 2, "203.0.113.7:1"))
	wantClosed(t, ts, header(t, 2, "[2001:db8::1]:1"))
	// Methods that start like the v1 signature are fine.
	c := dial(t, ts.addr)
	if _, err := io.WriteString(c, "PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("PUT from an untrusted peer: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("PUT from an untrusted peer: %d", res.StatusCode)
	}
	// Over TLS too: a direct TLS client works, a header before TLS is refused.
	tts := newServer(t, Config{Trusted: nobody, Required: true, HeaderTimeout: time.Second}, true, nil)
	wantBody(t, tts, nil, "127.0.0.1:")
	wantClosed(t, tts, header(t, 2, "203.0.113.7:1"))
}

func TestTLSAfterProxy(t *testing.T) {
	t.Parallel()

	ts := newServer(t, Config{Trusted: loopback, Required: true, HeaderTimeout: time.Second}, true, nil)
	wantBody(t, ts, header(t, 2, "203.0.113.70:5000"), "203.0.113.70:5000 tls=true")
	wantBody(t, ts, header(t, 1, "[2001:db8::70]:5001"), "[2001:db8::70]:5001 tls=true")
	wantClosed(t, ts, nil) // required: TLS without a header is refused
}

// Malformed, truncated and oversized headers close the connection without
// a response, and never take the server down.
func TestMalformedHeaders(t *testing.T) {
	t.Parallel()

	ts := newServer(t, Config{Trusted: loopback, Required: false, HeaderTimeout: 500 * time.Millisecond}, false, nil)
	sig := proxyproto.SIGV2
	v2 := func(verCmd, fam byte, length uint16, body []byte) []byte {
		b := append([]byte{}, sig...)
		b = append(b, verCmd, fam)
		b = binary.BigEndian.AppendUint16(b, length)
		return append(b, body...)
	}
	cases := map[string][]byte{
		"v1 garbage":         []byte("PROXY TCP4 garbage\r\nGET / HTTP/1.1\r\n\r\n"),
		"v1 bad port":        []byte("PROXY TCP4 1.2.3.4 5.6.7.8 99999 1\r\n"),
		"v1 family mismatch": []byte("PROXY TCP4 2001:db8::1 2001:db8::2 1 2\r\n"),
		"v1 no CRLF":         []byte("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\n"),
		"v1 too long":        []byte("PROXY TCP4 " + strings.Repeat("1", 150) + "\r\n"),
		"v2 bad version":     v2(0x31, 0x11, 12, make([]byte, 12)),
		"v2 bad family":      v2(0x21, 0x13, 12, make([]byte, 12)),
		"v2 short address":   v2(0x21, 0x11, 4, make([]byte, 4)),
		"v2 oversized":       v2(0x21, 0x11, 0xffff, make([]byte, 64)),
		"v2 proxy unspec":    v2(0x21, 0x00, 0, nil),
		"v2 bad TLV":         v2(0x21, 0x11, 15, append(make([]byte, 12), 0x01, 0x00, 0x09)),
	}
	for name, b := range cases {
		c := dial(t, ts.addr)
		if _, err := c.Write(b); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
			continue // already closed
		}
		if res, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil {
			_ = res.Body.Close()
			t.Errorf("%s: served with status %d", name, res.StatusCode)
		}
	}
	// Truncated: part of a header, then the sender goes away.
	for name, b := range map[string][]byte{
		"v1 truncated": []byte("PROXY TCP4 1.2.3.4"),
		"v2 truncated": v2(0x21, 0x11, 12, make([]byte, 5)),
		"v2 sig only":  sig[:7],
	} {
		c := dial(t, ts.addr)
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		if cw, ok := c.(*net.TCPConn); ok {
			_ = cw.CloseWrite()
		}
		if n, err := c.Read(make([]byte, 64)); err == nil || n > 0 {
			t.Errorf("%s: read %d bytes, err %v", name, n, err)
		}
	}
	// Random bytes after the v2 signature. A dial may be refused when the
	// accept backlog (somaxconn, 128 on macOS) is full under a parallel
	// -race run; that is not what this checks.
	for i := range 200 {
		junk := make([]byte, 4+i%40)
		_, _ = rand.Read(junk)
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ts.addr)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		_, _ = c.Write(append(append([]byte{}, sig...), junk...))
		_ = c.Close()
	}
	// Still serving (no panic took the server down).
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := get(t, ts, header(t, 2, "203.0.113.99:1"))
		if err == nil && strings.HasPrefix(got, "203.0.113.99:1 ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not serving after junk: %q %v", got, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A trusted peer that never sends a header, or sends one byte by byte,
// is cut at HeaderTimeout (not http.Server's longer ReadHeaderTimeout).
func TestHeaderTimeout(t *testing.T) {
	t.Parallel()

	const timeout = 300 * time.Millisecond
	for _, required := range []bool{true, false} {
		ts := newServer(t, Config{Trusted: loopback, Required: required, HeaderTimeout: timeout}, false, nil)
		for name, send := range map[string]func(net.Conn){
			"silent": func(net.Conn) {},
			"slow v2": func(c net.Conn) {
				go func() {
					for _, b := range header(t, 2, "203.0.113.1:1") {
						if _, err := c.Write([]byte{b}); err != nil {
							return
						}
						time.Sleep(50 * time.Millisecond)
					}
				}()
			},
			"slow v1": func(c net.Conn) {
				go func() {
					for _, b := range header(t, 1, "203.0.113.1:1") {
						if _, err := c.Write([]byte{b}); err != nil {
							return
						}
						time.Sleep(50 * time.Millisecond)
					}
				}()
			},
		} {
			c := dial(t, ts.addr)
			t0 := time.Now()
			send(c)
			_, err := io.ReadAll(c)
			d := time.Since(t0)
			if name == "slow v1" {
				// v1 must arrive in one read: a trickle is cut at once.
				if d > timeout+time.Second {
					t.Errorf("required=%v %s: closed after %v", required, name, d)
				}
				continue
			}
			if d < timeout-50*time.Millisecond || d > timeout+time.Second {
				t.Errorf("required=%v %s: closed after %v (err %v), want ~%v", required, name, d, err, timeout)
			}
		}
	}
}

// Header slowloris: many connections that never send the header hold no
// goroutine past HeaderTimeout.
func TestHeaderTimeoutNoGoroutineLeak(t *testing.T) {
	// Not parallel: compares runtime.NumGoroutine before and after.
	ts := newServer(t, Config{Trusted: loopback, Required: true, HeaderTimeout: 200 * time.Millisecond}, false, nil)
	wantBody(t, ts, header(t, 2, "203.0.113.1:1"), "203.0.113.1:1 ") // warm up
	time.Sleep(100 * time.Millisecond)
	before := runtime.NumGoroutine()
	conns := make([]net.Conn, 0, 100)
	for range 100 {
		conns = append(conns, dial(t, ts.addr))
	}
	for _, c := range conns {
		if _, err := io.ReadAll(c); err != nil && !isReset(err) {
			t.Fatalf("read: %v", err)
		}
		_ = c.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > before+2 {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines %d, before %d", runtime.NumGoroutine(), before)
		}
		time.Sleep(20 * time.Millisecond)
	}
	wantBody(t, ts, header(t, 2, "203.0.113.2:1"), "203.0.113.2:1 ")
}

func isReset(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) || strings.Contains(err.Error(), "reset")
}

// The per-IP cap applies to the client the header names (connlimit.Rekey);
// the load balancer itself is exempt.
func TestPerIPCapOnClientAddress(t *testing.T) {
	t.Parallel()

	var cl *connlimit.Listener
	ts := newServer(t, Config{Trusted: loopback, Required: true, HeaderTimeout: time.Second, Admit: connlimit.Rekey}, false,
		func(inner net.Listener) net.Listener {
			cl = connlimit.NewListener(inner, 100, 2, loopback)
			return cl
		})
	open := func(src string) (net.Conn, *bufio.Reader, error) {
		c := dial(t, ts.addr)
		if _, err := c.Write(header(t, 2, src)); err != nil {
			return nil, nil, err
		}
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			return nil, nil, err
		}
		br := bufio.NewReader(c)
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			return nil, nil, err
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return c, br, nil
	}
	for i := range 2 {
		if _, _, err := open(fmt.Sprintf("203.0.113.5:%d", 100+i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := open("203.0.113.5:200"); err == nil {
		t.Fatal("third connection of 203.0.113.5 admitted over the per-IP cap of 2")
	}
	for i := range 3 { // other clients through the same balancer: fine
		if _, _, err := open(fmt.Sprintf("203.0.113.%d:1", 10+i)); err != nil {
			t.Fatal(err)
		}
	}
	if n := cl.PerIP("203.0.113.5"); n != 2 {
		t.Fatalf("203.0.113.5 counted %d", n)
	}
	if n := cl.PerIP("127.0.0.1"); n != 0 {
		t.Fatalf("the balancer still counted for %d proxied connections", n)
	}
	if cl.RefusedPerIP() != 1 {
		t.Fatalf("refused per IP %d", cl.RefusedPerIP())
	}
}

func TestConnAccessors(t *testing.T) {
	t.Parallel()

	inner, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inner.Close() })
	ln := NewListener(inner, Config{Trusted: loopback, Required: true, HeaderTimeout: 200 * time.Millisecond})
	c := dial(t, ln.Addr().String())
	if _, err = c.Write(header(t, 2, "203.0.113.9:7", sslTLV(t))); err != nil {
		t.Fatal(err)
	}
	sc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sc.Close() }()
	pc := Unwrap(sc)
	if pc == nil || !pc.Trusted() || pc.PeerAddr().String() != c.LocalAddr().String() {
		t.Fatalf("peer %v", pc)
	}
	if got := sc.RemoteAddr().String(); got != "203.0.113.9:7" {
		t.Fatalf("RemoteAddr %s", got)
	}
	if Unwrap(tls.Server(sc, &tls.Config{MinVersion: tls.VersionTLS12})) != pc {
		t.Fatal("Unwrap through TLS")
	}
	ctx := ConnContext(context.Background(), sc)
	if FromContext(ctx) != pc || !ClientTLS(ctx) || ClientTLS(context.Background()) {
		t.Fatal("context")
	}
	// The header deadline is cleared afterwards: a read past it works.
	go func() { time.Sleep(500 * time.Millisecond); _, _ = c.Write([]byte("x")) }()
	b := make([]byte, 1)
	if _, err := sc.Read(b); err != nil || b[0] != 'x' {
		t.Fatalf("read after header: %v", err)
	}
}
