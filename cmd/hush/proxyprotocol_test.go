package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"github.com/pires/go-proxyproto/tlvparse"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/proxyprotocol"
)

// ppHeader formats a PROXY header (v1 or v2) for the client src.
func ppHeader(t *testing.T, version byte, src string, ssl bool) []byte {
	t.Helper()
	sa := net.TCPAddrFromAddrPort(netip.MustParseAddrPort(src))
	da := &net.TCPAddr{IP: net.ParseIP("10.9.9.9"), Port: 443}
	if sa.IP.To4() == nil {
		da = &net.TCPAddr{IP: net.ParseIP("2001:db8::9"), Port: 443}
	}
	h := proxyproto.HeaderProxyFromAddrs(version, sa, da)
	if ssl {
		tlv, err := tlvparse.PP2SSL{Client: tlvparse.PP2_BITFIELD_CLIENT_SSL,
			TLV: []proxyproto.TLV{{Type: proxyproto.PP2_SUBTYPE_SSL_VERSION, Value: []byte("TLSv1.3")}}}.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := h.SetTLVs([]proxyproto.TLV{tlv}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := h.Format()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ppClient is an HTTP client whose connections start with hdr (none if
// nil), like a load balancer's; over TLS when pool is set.
func ppClient(hdr []byte, pool *x509.CertPool) *http.Client {
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil || hdr == nil {
			return c, err
		}
		if _, err := c.Write(hdr); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}}
	if pool != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ppDo sends one request through c and returns status, headers and body.
func ppDo(t *testing.T, c *http.Client, method, url string, body any, hdr ...string) (int, http.Header, string, error) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Hush-Client", "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := c.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(b), err
}

// addrHandler adds /test/addr, answering "<RemoteAddr> tls=<bool>".
func addrHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/test/addr" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprintf(w, "%s tls=%v", r.RemoteAddr, r.TLS != nil) //nolint:gosec // G705: a text/plain test response with the peer address, not HTML
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ppConfig enables PROXY protocol for the given load balancers.
func ppConfig(t *testing.T, trusted []string, required bool, mut func(*config.Config)) config.Config {
	t.Helper()
	cfg := testConfig(t, 5*time.Second, 0, 0)
	cfg.ProxyProtocol = config.ProxyProtocol{Enabled: true, Trusted: trusted, Required: required, HeaderTimeout: config.Duration(time.Second)}
	if mut != nil {
		mut(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func wantAddr(t *testing.T, c *http.Client, base, want string) {
	t.Helper()
	code, _, body, err := ppDo(t, c, "GET", base+"/test/addr", nil)
	if err != nil || code != 200 || !strings.HasPrefix(body, want) {
		t.Fatalf("/test/addr: %d %q %v, want prefix %q", code, body, err, want)
	}
}

// v1 and v2 (IPv4 and IPv6) from a trusted load balancer: the handler,
// the audit log and the rate-limit bucket see the header's client.
func TestProxyProtocolClientAddress(t *testing.T) {
	t.Parallel()

	auditPath := filepath.Join(t.TempDir(), "audit.log")
	cfg := ppConfig(t, []string{"127.0.0.1/32"}, true, func(c *config.Config) {
		c.Audit = config.Audit{Enabled: true, Output: auditPath, LogIP: true}
		c.RateLimit.PerMinute, c.RateLimit.Burst = 1, 1
	})
	o := testOpts()
	o.handler = addrHandler
	logs, log := testLogger(t)
	o.log = log
	r := startRun(t, cfg, o)
	base := "http://" + r.addr

	if !strings.Contains(logs.String(), "proxy_protocol=on") {
		t.Errorf("startup line lacks proxy_protocol=on:\n%s", logs.String())
	}
	wantAddr(t, ppClient(ppHeader(t, 1, "203.0.113.7:4000", false), nil), base, "203.0.113.7:4000 ")
	wantAddr(t, ppClient(ppHeader(t, 2, "198.51.100.8:4001", false), nil), base, "198.51.100.8:4001 ")
	wantAddr(t, ppClient(ppHeader(t, 1, "[2001:db8::7]:4002", false), nil), base, "[2001:db8::7]:4002 ")
	wantAddr(t, ppClient(ppHeader(t, 2, "[2001:db8::8]:4003", false), nil), base, "[2001:db8::8]:4003 ")

	// LOCAL (the balancer's own health check): the balancer's address.
	local, err := (&proxyproto.Header{Version: 2, Command: proxyproto.LOCAL, TransportProtocol: proxyproto.UNSPEC}).Format()
	if err != nil {
		t.Fatal(err)
	}
	wantAddr(t, ppClient(local, nil), base, "127.0.0.1:")
	// required: a trusted peer without a header is closed.
	if code, _, body, err := ppDo(t, ppClient(nil, nil), "GET", base+"/test/addr", nil); err == nil {
		t.Fatalf("no header from a trusted peer served: %d %q", code, body)
	}

	// The rate-limit bucket and the audit IP follow the header.
	create := func(src string) int {
		t.Helper()
		code, _, body, err := ppDo(t, ppClient(ppHeader(t, 2, src, false), nil), "POST", base+"/api/secrets",
			map[string]any{"ciphertext": randEnvelope(64), "expiresIn": 3600, "oneTime": true})
		if err != nil {
			t.Fatal(err)
		}
		if code != 201 && code != 429 {
			t.Fatalf("create from %s: %d %s", src, code, body)
		}
		return code
	}
	if create("203.0.113.30:1") != 201 || create("203.0.113.30:2") != 429 {
		t.Fatal("burst of 1 per client not enforced on the header's address")
	}
	if create("198.51.100.40:1") != 201 {
		t.Fatal("another client behind the same balancer was rate limited")
	}
	audit := waitFile(t, auditPath, `"ip":"198.51.100.40"`)
	if !strings.Contains(audit, `"ip":"203.0.113.30"`) || strings.Contains(audit, `"ip":"127.0.0.1"`) {
		t.Fatalf("audit IPs:\n%s", audit)
	}
}

// waitFile polls path until it contains want, and returns it.
func waitFile(t *testing.T, path, want string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, _ := os.ReadFile(path) //nolint:gosec // G304: a path in the test's temp dir
		if strings.Contains(string(b), want) || time.Now().After(deadline) {
			if !strings.Contains(string(b), want) {
				t.Fatalf("%s lacks %s:\n%s", path, want, b)
			}
			return string(b)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// required: false serves a trusted peer without a header with its own
// address; a peer outside proxy_protocol.trusted that sends a header is
// rejected, one without a header works as before.
func TestProxyProtocolOptionalAndUntrusted(t *testing.T) {
	t.Parallel()

	o := testOpts()
	o.handler = addrHandler
	opt := startRun(t, ppConfig(t, []string{"127.0.0.1/32"}, false, nil), o)
	wantAddr(t, ppClient(nil, nil), "http://"+opt.addr, "127.0.0.1:")
	wantAddr(t, ppClient(ppHeader(t, 2, "203.0.113.9:1", false), nil), "http://"+opt.addr, "203.0.113.9:1 ")

	untrusted := startRun(t, ppConfig(t, []string{"10.0.0.0/8"}, true, nil), o)
	base := "http://" + untrusted.addr
	wantAddr(t, ppClient(nil, nil), base, "127.0.0.1:")
	for _, v := range []byte{1, 2} {
		if code, _, body, err := ppDo(t, ppClient(ppHeader(t, v, "203.0.113.9:1", false), nil), "GET", base+"/test/addr", nil); err == nil {
			t.Fatalf("v%d header from an untrusted peer served: %d %q", v, code, body)
		}
	}
	if code, _, _, err := ppDo(t, ppClient(nil, nil), "GET", base+"/healthz", nil); err != nil || code != 200 {
		t.Fatalf("health check from an untrusted peer: %d %v", code, err)
	}
}

// TCP -> PROXY -> TLS -> HTTP with the built-in TLS; and PP2_TYPE_SSL from
// a trusted balancer counts as HTTPS (HSTS) on a plain listener.
func TestProxyProtocolTLSAndHTTPS(t *testing.T) {
	t.Parallel()

	o := testOpts()
	o.handler = addrHandler
	cert, key, pool := selfSigned(t)
	tlsRun := startRun(t, ppConfig(t, []string{"127.0.0.1/32"}, true, func(c *config.Config) {
		c.TLS = config.TLS{Cert: cert, Key: key}
	}), o)
	wantAddr(t, ppClient(ppHeader(t, 2, "203.0.113.70:5000", false), pool), "https://"+tlsRun.addr, "203.0.113.70:5000 tls=true")
	wantAddr(t, ppClient(ppHeader(t, 1, "[2001:db8::70]:5001", false), pool), "https://"+tlsRun.addr, "[2001:db8::70]:5001 tls=true")
	if _, _, _, err := ppDo(t, ppClient(nil, pool), "GET", "https://"+tlsRun.addr+"/test/addr", nil); err == nil {
		t.Fatal("TLS without a header served (required)")
	}

	plain := startRun(t, ppConfig(t, []string{"127.0.0.1/32"}, true, func(c *config.Config) {
		c.PublicURL = "https://secrets.example.com"
	}), o)
	hsts := func(ssl bool) string {
		t.Helper()
		code, h, _, err := ppDo(t, ppClient(ppHeader(t, 2, "203.0.113.71:1", ssl), nil), "GET", "http://"+plain.addr+"/healthz", nil)
		if err != nil || code != 200 {
			t.Fatalf("healthz: %d %v", code, err)
		}
		return h.Get("Strict-Transport-Security")
	}
	if hsts(true) == "" {
		t.Error("no HSTS although the balancer reported a TLS client")
	}
	if hsts(false) != "" {
		t.Error("HSTS without TLS or the SSL TLV")
	}
}

// The secure-cookie decision follows PP2_TYPE_SSL (sign-in state cookie on
// an http public_url: Secure and __Host- only when the balancer says TLS).
func TestProxyProtocolSecureCookie(t *testing.T) {
	t.Parallel()

	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize",
			"token_endpoint": idp.URL + "/token", "jwks_uri": idp.URL + "/jwks", "response_types_supported": []string{"code"},
			"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"ES256"}})
	}))
	t.Cleanup(idp.Close)
	r := startRun(t, ppConfig(t, []string{"127.0.0.1/32"}, true, func(c *config.Config) {
		c.PublicURL = "http://localhost:1337"
		c.Auth.Enabled, c.Auth.Issuer, c.Auth.ClientID, c.Auth.ClientSecret = true, idp.URL, "hush", "secret"
		c.Auth.SessionKey = strings.Repeat("k", 32)
	}), testOpts())
	cookie := func(ssl bool) *http.Cookie {
		t.Helper()
		code, h, body, err := ppDo(t, ppClient(ppHeader(t, 2, "203.0.113.72:1", ssl), nil), "GET", "http://"+r.addr+"/auth/login", nil)
		if err != nil || code != http.StatusFound {
			t.Fatalf("login: %d %q %v", code, body, err)
		}
		cs := (&http.Response{Header: h}).Cookies()
		if len(cs) != 1 {
			t.Fatalf("cookies %v", cs)
		}
		return cs[0]
	}
	if c := cookie(true); !c.Secure || c.Name != "__Host-hush_login" {
		t.Errorf("with the SSL TLV: %s secure=%v", c.Name, c.Secure)
	}
	if c := cookie(false); c.Secure || c.Name != "hush_login" {
		t.Errorf("without the SSL TLV: %s secure=%v", c.Name, c.Secure)
	}
}

// max_connections_per_ip counts the client the header names, not the
// balancer, which is exempt.
func TestProxyProtocolPerIPCap(t *testing.T) {
	t.Parallel()

	o := testOpts()
	o.handler = addrHandler
	r := startRun(t, ppConfig(t, []string{"127.0.0.1/32"}, true, func(c *config.Config) {
		c.HTTP.MaxConnectionsPerIP = 2
	}), o)
	open := func(src string) error {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		if _, err := c.Write(ppHeader(t, 2, src, false)); err != nil {
			return err
		}
		return rawGet(c, bufio.NewReader(c), "/test/addr") // stays open (keep-alive)
	}
	for i := range 2 {
		if err := open(fmt.Sprintf("203.0.113.5:%d", 100+i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := open("203.0.113.5:200"); err == nil {
		t.Fatal("third connection of 203.0.113.5 admitted over the per-IP cap of 2")
	}
	for i := range 4 { // 6+ connections from the balancer in total: exempt
		if err := open(fmt.Sprintf("198.51.100.%d:1", 10+i)); err != nil {
			t.Fatalf("client %d behind the balancer: %v", i, err)
		}
	}
}

// Connections from a PROXY load balancer are evicted last at
// max_connections (like trusted proxies'): eviction looks at the TCP peer,
// not at the client the header names.
func TestProxyProtocolBalancerEvictedLast(t *testing.T) {
	t.Parallel()

	inner, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inner.Close() })
	cfg := config.Default()
	cfg.ProxyProtocol = config.ProxyProtocol{Enabled: true, Trusted: []string{"127.0.0.1/32"}, Required: true, HeaderTimeout: config.Duration(time.Second)}
	ln := proxyprotocol.NewListener(inner, proxyprotocol.Config{Trusted: func(ip net.IP) bool { return ip.IsLoopback() },
		Required: true, HeaderTimeout: time.Second})
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if _, err = c.Write(ppHeader(t, 2, "198.51.100.1:1", false)); err != nil {
		t.Fatal(err)
	}
	sc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sc.Close() })
	if sc.RemoteAddr().String() != "198.51.100.1:1" || !connIP(sc).Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("remote %s, peer %s", sc.RemoteAddr(), connIP(sc))
	}
	keep := evictLast(exemptNets(cfg))
	if !keep(sc) || !keep(tls.Server(sc, &tls.Config{MinVersion: tls.VersionTLS12})) {
		t.Fatal("the balancer's connection is not kept")
	}
	cfg.ProxyProtocol.Enabled = false
	if evictLast(exemptNets(cfg))(sc) {
		t.Fatal("kept with proxy_protocol disabled")
	}

	tr := newConnTracker()
	other := fakeConn{ip: "198.51.100.2"}
	tr.track(sc, http.StateIdle) // idle longest
	time.Sleep(5 * time.Millisecond)
	tr.track(&other, http.StateIdle)
	if !tr.evictIdle(0, keep) || !other.closed {
		t.Fatal("the direct client's idle connection was not evicted first")
	}
	if !tr.evictIdle(0, keep) {
		t.Fatal("the balancer's connection not taken as the last resort")
	}
	if _, err := sc.Read(make([]byte, 1)); err == nil {
		t.Fatal("evicted connection still open")
	}
}

// CDN -> L4 load balancer -> Hush: the PROXY header names a CDN edge
// listed in trusted_proxies, whose X-Forwarded-For names the client.
func TestProxyProtocolChainWithForwardedFor(t *testing.T) {
	t.Parallel()

	auditPath := filepath.Join(t.TempDir(), "audit.log")
	r := startRun(t, ppConfig(t, []string{"127.0.0.1/32"}, true, func(c *config.Config) {
		c.TrustedProxies = []string{"203.0.113.0/24"}
		c.Audit = config.Audit{Enabled: true, Output: auditPath, LogIP: true}
	}), testOpts())
	code, h, body, err := ppDo(t, ppClient(ppHeader(t, 2, "203.0.113.50:1", false), nil), "POST", "http://"+r.addr+"/api/secrets",
		map[string]any{"ciphertext": randEnvelope(64), "expiresIn": 3600, "oneTime": true},
		"X-Forwarded-For", "192.0.2.1, 198.51.100.77", "X-Request-ID", "chain-test-1")
	if err != nil || code != 201 {
		t.Fatalf("create: %d %q %v", code, body, err)
	}
	if h.Get("X-Request-ID") != "chain-test-1" {
		t.Errorf("X-Request-ID from a trusted proxy behind the balancer not kept: %q", h.Get("X-Request-ID"))
	}
	audit := waitFile(t, auditPath, `"ip":"198.51.100.77"`)
	if strings.Contains(audit, "203.0.113.50") || strings.Contains(audit, "192.0.2.1") {
		t.Fatalf("audit:\n%s", audit)
	}
	// Without the CDN hop being trusted, X-Forwarded-For is ignored.
	code, h, _, err = ppDo(t, ppClient(ppHeader(t, 2, "198.51.100.60:1", false), nil), "GET", "http://"+r.addr+"/healthz", nil,
		"X-Request-ID", "spoofed-1")
	if err != nil || code != 200 || h.Get("X-Request-ID") == "spoofed-1" {
		t.Fatalf("untrusted client's X-Request-ID kept: %d %q %v", code, h.Get("X-Request-ID"), err)
	}
}
