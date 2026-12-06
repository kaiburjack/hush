package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/connlimit"
)

// evictServer serves on a capped listener wired like start() does (the
// connection tracker and idle eviction). slow requests ("/slow") block
// until release is closed.
func evictServer(t *testing.T, maxConns, perIP int, trusted []string, tlsOn bool, minIdle time.Duration) (addr string, ln *connlimit.Listener, release chan struct{}) {
	t.Helper()
	inner, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln = connlimit.NewListener(inner, maxConns, perIP, connlimit.ExemptNets(trustedNets(trusted)))
	tr := newConnTracker()
	installEviction(ln, tr, trustedNets(trusted), minIdle)
	release = make(chan struct{})
	hc := config.Default().HTTP
	hs := newHTTPServer(ln.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-release
		}
		_, _ = io.WriteString(w, "ok")
	}), hc)
	hs.ConnState = tr.track
	var tc config.TLS
	if tlsOn {
		tc.Cert, tc.Key, _ = selfSigned(t)
	}
	go func() { _ = serve(hs, ln, tc) }()
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(ctx) // test cleanup
	})
	return ln.Addr().String(), ln, release
}

// rawGet sends one keep-alive GET on c and reads the response.
func rawGet(c net.Conn, br *bufio.Reader, path string) error {
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path); err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, res.Body)
	return errors.Join(err, res.Body.Close())
}

func keepAlive(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	br := bufio.NewReader(c)
	if err := rawGet(c, br, "/"); err != nil {
		t.Fatal(err)
	}
	return c, br
}

// Perf finding: idle keep-alive connections at max_connections locked new
// users out (40 of 240 served). At the cap, the longest-idle connection is
// now closed to admit the new one; busy connections never are.
func TestIdleEvictionAtMaxConnections(t *testing.T) {
	t.Parallel()

	addr, ln, release := evictServer(t, 3, 10, nil, false, 200*time.Millisecond)

	busy, _ := keepAlive(t, addr)
	go func() { _ = rawGet(busy, bufio.NewReader(busy), "/slow") }() // in flight until release
	oldest, oldestR := keepAlive(t, addr)
	time.Sleep(50 * time.Millisecond)
	keepAlive(t, addr)                 // newer
	time.Sleep(300 * time.Millisecond) // both idle long enough

	// The cap is reached: a new client is admitted, the oldest idle
	// connection is closed, the busy one survives.
	if c, br := keepAlive(t, addr); c == nil || br == nil {
		t.Fatal("new client not served")
	}
	if ln.Evicted() != 1 {
		t.Fatalf("evicted %d", ln.Evicted())
	}
	if err := rawGet(oldest, oldestR, "/"); err == nil {
		t.Fatal("the longest-idle connection was not closed")
	}
	close(release)
	time.Sleep(50 * time.Millisecond)
	if n := ln.Open(); n > 3 {
		t.Fatalf("%d open over the cap", n)
	}
}

// Connections idle for less than evictMinIdle are not evicted (the gap
// between two requests of one page load): the new one is refused.
func TestNoEvictionOfFreshIdle(t *testing.T) {
	t.Parallel()

	addr, ln, _ := evictServer(t, 2, 10, nil, false, time.Hour)
	keepAlive(t, addr)
	keepAlive(t, addr)
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err == nil {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		if res, rerr := http.ReadResponse(bufio.NewReader(c), nil); rerr == nil {
			_ = res.Body.Close()
			t.Fatal("served over the cap without an idle victim")
		}
		_ = c.Close()
	}
	if ln.Evicted() != 0 || ln.Refused() == 0 {
		t.Fatalf("evicted %d refused %d", ln.Evicted(), ln.Refused())
	}
}

// Over TLS the underlying socket is closed (no blocking close_notify), and
// the slot is free at once.
func TestIdleEvictionTLS(t *testing.T) {
	t.Parallel()

	addr, ln, _ := evictServer(t, 1, 10, nil, true, 100*time.Millisecond)
	client := func() *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // G402: the test's self-signed certificate
	}
	get := func(c *http.Client) error {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", "https://"+addr+"/", nil)
		res, err := c.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, res.Body)
		return res.Body.Close()
	}
	a := client()
	if err := get(a); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := get(client()); err != nil {
		t.Fatalf("second client at the cap: %v", err)
	}
	if ln.Evicted() != 1 {
		t.Fatalf("evicted %d", ln.Evicted())
	}
}

// Trusted proxies are exempt from max_connections_per_ip (one proxy
// carries many users), and their idle connections are evicted only when no
// other idle connection qualifies.
func TestTrustedProxyExemptAndEvictedLast(t *testing.T) {
	t.Parallel()

	addr, ln, _ := evictServer(t, 100, 1, []string{"127.0.0.1"}, false, evictMinIdle)
	for range 5 {
		keepAlive(t, addr) // all from 127.0.0.1: over the per-IP cap of 1, but exempt
	}
	if ln.PerIP("127.0.0.1") != 5 || ln.RefusedPerIP() != 0 {
		t.Fatalf("per-IP %d refused %d", ln.PerIP("127.0.0.1"), ln.RefusedPerIP())
	}

	tr := newConnTracker()
	proxy, client := fakeConn{ip: "10.0.0.1"}, fakeConn{ip: "198.51.100.1"}
	tr.track(&proxy, http.StateIdle)
	time.Sleep(5 * time.Millisecond)
	tr.track(&client, http.StateIdle)
	keep := func(c net.Conn) bool { return strings.HasPrefix(c.RemoteAddr().String(), "10.") }
	if !tr.evictIdle(0, keep) || !client.closed || proxy.closed {
		t.Fatalf("client closed %v, proxy closed %v", client.closed, proxy.closed)
	}
	if !tr.evictIdle(0, keep) || !proxy.closed {
		t.Fatal("the proxy's idle connection not taken as the last resort")
	}
	if tr.evictIdle(0, keep) {
		t.Fatal("evicted from an empty tracker")
	}
}

type fakeConn struct {
	net.Conn
	ip     string
	closed bool
}

func (f *fakeConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(f.ip), Port: 1} }
func (f *fakeConn) Close() error         { f.closed = true; return nil }

// http.max_concurrent_streams is advertised in the server's HTTP/2
// SETTINGS (default 100).
func TestHTTP2MaxConcurrentStreams(t *testing.T) {
	t.Parallel()

	cert, key, _ := selfSigned(t)
	addr := startServe(t, config.TLS{Cert: cert, Key: key})
	c, err := (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}).DialContext(t.Context(), "tcp", addr) //nolint:gosec // G402: the test's self-signed certificate
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }() // test cleanup
	if _, werr := c.Write([]byte(http2.ClientPreface)); werr != nil {
		t.Fatal(werr)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	fr := http2.NewFramer(c, c)
	if werr := fr.WriteSettings(); werr != nil {
		t.Fatal(werr)
	}
	f, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	sf, ok := f.(*http2.SettingsFrame)
	if !ok {
		t.Fatalf("first frame %T", f)
	}
	if v, ok := sf.Value(http2.SettingMaxConcurrentStreams); !ok || v != 100 {
		t.Fatalf("SETTINGS_MAX_CONCURRENT_STREAMS = %d (%v)", v, ok)
	}
}
