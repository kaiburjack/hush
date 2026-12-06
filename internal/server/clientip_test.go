package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

// ipServer builds a server with the given trusted proxies and client_ip
// settings.
func ipServer(t *testing.T, trusted []string, header, proto string) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.Database.Driver = "memory"
	cfg.Files.Enabled = false
	cfg.TrustedProxies = trusted
	if header == "" {
		header = config.DefaultClientIPHeader
	}
	cfg.ClientIP = config.ClientIP{Header: header, ProtoHeader: proto}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Config: cfg, Store: store.NewMemory()})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ipReq builds a request from remote with header name/value pairs (a name
// may repeat: several header lines).
func ipReq(t *testing.T, remote string, hdr ...string) *http.Request {
	r := httptest.NewRequestWithContext(t.Context(), "GET", "/", nil)
	r.RemoteAddr = remote
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Add(hdr[i], hdr[i+1])
	}
	return r
}

type ipCase struct {
	name   string
	remote string
	hdr    []string
	want   string
}

func runIPCases(t *testing.T, s *Server, cases []ipCase) {
	t.Helper()
	for _, c := range cases {
		if got := s.clientIP(ipReq(t, c.remote, c.hdr...)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// List header: X-Forwarded-For (the default), with trusted and untrusted
// peers and spoofing attempts.
func TestClientIPXForwardedFor(t *testing.T) {
	t.Parallel()

	s := ipServer(t, []string{"10.0.0.0/8", "fd00::/64"}, "", "")
	const xff = "X-Forwarded-For"
	runIPCases(t, s, []ipCase{
		{"untrusted peer sends the header itself", "203.0.113.9:1", []string{xff, "1.2.3.4"}, "203.0.113.9"},
		{"trusted proxy", "10.0.0.1:1", []string{xff, "198.51.100.7"}, "198.51.100.7"},
		{"client prepends fake hops", "10.0.0.1:1", []string{xff, "6.6.6.6, 7.7.7.7, 198.51.100.7"}, "198.51.100.7"},
		{"chain of trusted proxies", "10.0.0.1:1", []string{xff, "198.51.100.7, 10.9.9.9"}, "198.51.100.7"},
		{"several header lines", "10.0.0.1:1", []string{xff, "6.6.6.6", xff, "198.51.100.7"}, "198.51.100.7"},
		{"garbage value", "10.0.0.1:1", []string{xff, "<script>"}, "10.0.0.1"},
		{"garbage left of the client is never reached", "10.0.0.1:1", []string{xff, "x, 198.51.100.7"}, "198.51.100.7"},
		{"IPv6 with brackets and port", "10.0.0.1:1", []string{xff, "[2001:db8::7]:443"}, "2001:db8::7"},
		{"IPv4 with port", "10.0.0.1:1", []string{xff, "198.51.100.7:5555"}, "198.51.100.7"},
		{"mapped IPv4 hop", "10.0.0.1:1", []string{xff, "::ffff:198.51.100.7"}, "198.51.100.7"},
		{"mapped IPv4 peer is trusted", "[::ffff:10.0.0.1]:1", []string{xff, "198.51.100.7"}, "198.51.100.7"},
		{"mapped IPv4 peer, untrusted", "[::ffff:203.0.113.9]:1", nil, "203.0.113.9"},
		{"zone stripped", "[fe80::1%eth0]:1", nil, "fe80::1"},
		{"trusted IPv6 proxy", "[fd00::5]:1", []string{xff, "2001:db8::9"}, "2001:db8::9"},
		{"other headers ignored", "10.0.0.1:1", []string{"X-Real-IP", "6.6.6.6", "Forwarded", "for=6.6.6.6"}, "10.0.0.1"},
	})
}

// List header: Forwarded (RFC 7239).
func TestClientIPForwarded(t *testing.T) {
	t.Parallel()

	s := ipServer(t, []string{"10.0.0.0/8"}, "forwarded", "")
	const fw = "Forwarded"
	runIPCases(t, s, []ipCase{
		{"untrusted peer", "203.0.113.9:1", []string{fw, "for=1.2.3.4"}, "203.0.113.9"},
		{"simple", "10.0.0.1:1", []string{fw, "for=198.51.100.7;proto=https"}, "198.51.100.7"},
		{"quoted IPv6 with port", "10.0.0.1:1", []string{fw, `for="[2001:db8::1]:443"`}, "2001:db8::1"},
		{"case-insensitive name", "10.0.0.1:1", []string{fw, "For=198.51.100.7"}, "198.51.100.7"},
		{"fake hops prepended", "10.0.0.1:1", []string{fw, "for=6.6.6.6, for=198.51.100.7;by=10.0.0.1"}, "198.51.100.7"},
		{"trusted hops skipped", "10.0.0.1:1", []string{fw, "for=198.51.100.7, for=10.2.2.2"}, "198.51.100.7"},
		{"several header lines", "10.0.0.1:1", []string{fw, "for=6.6.6.6", fw, "for=198.51.100.7"}, "198.51.100.7"},
		{"comma inside quotes", "10.0.0.1:1", []string{fw, `for=198.51.100.7;x="a,b"`}, "198.51.100.7"},
		{"unknown is malformed", "10.0.0.1:1", []string{fw, "for=198.51.100.7, for=unknown"}, "10.0.0.1"},
		{"obfuscated is malformed", "10.0.0.1:1", []string{fw, "for=_hidden"}, "10.0.0.1"},
		{"no for=", "10.0.0.1:1", []string{fw, "proto=https"}, "10.0.0.1"},
		{"mapped IPv4", "10.0.0.1:1", []string{fw, `for="[::ffff:198.51.100.7]"`}, "198.51.100.7"},
		{"X-Forwarded-For ignored", "10.0.0.1:1", []string{"X-Forwarded-For", "6.6.6.6"}, "10.0.0.1"},
	})
}

// Single-value headers (CF-Connecting-IP and friends).
func TestClientIPSingleValueHeader(t *testing.T) {
	t.Parallel()

	s := ipServer(t, []string{"10.0.0.0/8"}, "cf-connecting-ip", "")
	const h = "CF-Connecting-IP"
	runIPCases(t, s, []ipCase{
		{"untrusted peer sends the header itself", "203.0.113.9:1", []string{h, "1.2.3.4"}, "203.0.113.9"},
		{"trusted proxy", "10.0.0.1:1", []string{h, "198.51.100.7"}, "198.51.100.7"},
		{"trimmed", "10.0.0.1:1", []string{h, "  198.51.100.7 "}, "198.51.100.7"},
		{"several lines: the last (closest proxy) wins", "10.0.0.1:1", []string{h, "6.6.6.6", h, "198.51.100.7"}, "198.51.100.7"},
		{"comma list: the last wins", "10.0.0.1:1", []string{h, "6.6.6.6, 198.51.100.7"}, "198.51.100.7"},
		{"a trusted address is still the client", "10.0.0.1:1", []string{h, "10.3.3.3"}, "10.3.3.3"},
		{"garbage falls back to the peer", "10.0.0.1:1", []string{h, "not-an-ip"}, "10.0.0.1"},
		{"garbage last value falls back to the peer", "10.0.0.1:1", []string{h, "198.51.100.7, x"}, "10.0.0.1"},
		{"IPv6 with brackets and port", "10.0.0.1:1", []string{h, "[2001:db8::7]:443"}, "2001:db8::7"},
		{"IPv4 with port", "10.0.0.1:1", []string{h, "198.51.100.7:80"}, "198.51.100.7"},
		{"mapped IPv4", "10.0.0.1:1", []string{h, "::ffff:198.51.100.7"}, "198.51.100.7"},
		{"absent", "10.0.0.1:1", nil, "10.0.0.1"},
		{"X-Forwarded-For ignored", "10.0.0.1:1", []string{"X-Forwarded-For", "6.6.6.6"}, "10.0.0.1"},
	})
	if got := ipServer(t, []string{"10.0.0.0/8"}, "X-Real-IP", "").clientIP(ipReq(t, "10.0.0.1:1", "X-Real-Ip", "198.51.100.8")); got != "198.51.100.8" {
		t.Errorf("X-Real-IP: %s", got)
	}
}

// Secure-cookie / HSTS detection: X-Forwarded-Proto by default, Forwarded's
// proto= with header: Forwarded, or a custom proto_header; only from
// trusted peers.
func TestClientIPProtoHeader(t *testing.T) {
	t.Parallel()

	type pc struct {
		name   string
		remote string
		hdr    []string
		want   bool
	}
	run := func(s *Server, cases []pc) {
		t.Helper()
		for _, c := range cases {
			if got := s.secureRequest(ipReq(t, c.remote, c.hdr...)); got != c.want {
				t.Errorf("%s: %v", c.name, got)
			}
		}
	}
	run(ipServer(t, []string{"10.0.0.0/8"}, "", ""), []pc{
		{"default header", "10.0.0.1:1", []string{"X-Forwarded-Proto", "https"}, true},
		{"untrusted peer", "203.0.113.1:1", []string{"X-Forwarded-Proto", "https"}, false},
		{"Forwarded ignored by default", "10.0.0.1:1", []string{"Forwarded", "for=1.2.3.4;proto=https"}, false},
		// Info 2: the rightmost value counts (the proxy's), as for addresses.
		{"client-sent https left of the proxy's http", "10.0.0.1:1", []string{"X-Forwarded-Proto", "https, http"}, false},
		{"proxy appended https", "10.0.0.1:1", []string{"X-Forwarded-Proto", "http, https"}, true},
		{"client line, then the proxy's line", "10.0.0.1:1", []string{"X-Forwarded-Proto", "https", "X-Forwarded-Proto", "http"}, false},
		{"last line counts", "10.0.0.1:1", []string{"X-Forwarded-Proto", "http", "X-Forwarded-Proto", " HTTPS "}, true},
	})
	run(ipServer(t, []string{"10.0.0.0/8"}, "Forwarded", ""), []pc{
		{"proto= of the client's element", "10.0.0.1:1", []string{"Forwarded", "for=198.51.100.7;proto=https"}, true},
		{"quoted, any case", "10.0.0.1:1", []string{"Forwarded", `for=198.51.100.7;Proto="HTTPS"`}, true},
		{"http", "10.0.0.1:1", []string{"Forwarded", "for=198.51.100.7;proto=http"}, false},
		{"a fake https hop left of the client", "10.0.0.1:1", []string{"Forwarded", "for=6.6.6.6;proto=https, for=198.51.100.7;proto=http"}, false},
		{"client behind two proxies", "10.0.0.1:1", []string{"Forwarded", "for=198.51.100.7;proto=https, for=10.1.1.1;proto=http"}, true},
		{"X-Forwarded-Proto ignored", "10.0.0.1:1", []string{"X-Forwarded-Proto", "https"}, false},
		{"untrusted peer", "203.0.113.1:1", []string{"Forwarded", "for=198.51.100.7;proto=https"}, false},
	})
	run(ipServer(t, []string{"10.0.0.0/8"}, "Forwarded", "X-Forwarded-Proto"), []pc{
		{"explicit proto_header wins over proto=", "10.0.0.1:1", []string{"Forwarded", "for=198.51.100.7;proto=https"}, false},
		{"explicit proto_header", "10.0.0.1:1", []string{"X-Forwarded-Proto", "https"}, true},
	})
	run(ipServer(t, []string{"10.0.0.0/8"}, "CF-Connecting-IP", "X-Forwarded-Scheme"), []pc{
		{"custom proto header", "10.0.0.1:1", []string{"X-Forwarded-Scheme", "https"}, true},
		{"default one ignored", "10.0.0.1:1", []string{"X-Forwarded-Proto", "https"}, false},
		{"custom, untrusted peer", "203.0.113.1:1", []string{"X-Forwarded-Scheme", "https"}, false},
	})
}

func TestClientIPConfigValidation(t *testing.T) {
	t.Parallel()

	bad := map[string]func(*config.Config){
		"invalid token":            func(c *config.Config) { c.TrustedProxies, c.ClientIP.Header = []string{"10.0.0.1"}, "X Real IP" },
		"empty":                    func(c *config.Config) { c.ClientIP.Header = " " },
		"Host":                     func(c *config.Config) { c.TrustedProxies, c.ClientIP.Header = []string{"10.0.0.1"}, "host" },
		"Cookie":                   func(c *config.Config) { c.TrustedProxies, c.ClientIP.Header = []string{"10.0.0.1"}, "Cookie" },
		"Authorization":            func(c *config.Config) { c.TrustedProxies, c.ClientIP.Header = []string{"10.0.0.1"}, "Authorization" },
		"Content-*":                func(c *config.Config) { c.TrustedProxies, c.ClientIP.Header = []string{"10.0.0.1"}, "Content-Type" },
		"hop-by-hop":               func(c *config.Config) { c.TrustedProxies, c.ClientIP.Header = []string{"10.0.0.1"}, "Connection" },
		"hop-by-hop TE":            func(c *config.Config) { c.TrustedProxies, c.ClientIP.Header = []string{"10.0.0.1"}, "te" },
		"proto Cookie":             func(c *config.Config) { c.TrustedProxies, c.ClientIP.ProtoHeader = []string{"10.0.0.1"}, "Cookie" },
		"custom without proxies":   func(c *config.Config) { c.ClientIP.Header = "CF-Connecting-IP" },
		"proto custom w/o proxies": func(c *config.Config) { c.ClientIP.ProtoHeader = "X-Forwarded-Scheme" },
		"mock with trusted proxies": func(c *config.Config) {
			c.TrustedProxies, c.Auth.Enabled, c.Auth.Mock = []string{"10.0.0.1"}, true, true
		},
	}
	for name, mut := range bad {
		c := config.Default()
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c := config.Default()
	c.ClientIP.Header = "CF-Connecting-IP"
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "never be used") || !strings.Contains(err.Error(), "pick their own IP") {
		t.Errorf("custom header without trusted_proxies: %v", err)
	}
	for _, h := range []string{"X-Forwarded-For", "x-forwarded-for", "Forwarded", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP",
		"Fastly-Client-IP", "X-Client-IP", "X-Azure-ClientIP", "X-Envoy-External-Address"} {
		c := config.Default()
		c.TrustedProxies, c.ClientIP.Header = []string{"10.0.0.1"}, h
		if err := c.Validate(); err != nil {
			t.Errorf("%s refused: %v", h, err)
		}
	}
	env := map[string]string{
		"HUSH_CLIENT_IP_HEADER":       "True-Client-IP",
		"HUSH_CLIENT_IP_PROTO_HEADER": "X-Forwarded-Scheme",
		"HUSH_DATABASE_DRIVER":        "memory",
	}
	lookup := func(k string) (string, bool) { // these over the process environment
		if v, ok := env[k]; ok {
			return v, true
		}
		return os.LookupEnv(k)
	}
	if _, err := config.LoadWithEnv("", lookup); err == nil || !strings.Contains(err.Error(), "client_ip.header") {
		t.Errorf("env override without trusted proxies: %v", err)
	}
}

// Two clients behind one trusted proxy (custom header) get their own
// rate-limit buckets and their own audit IPs; the proxy itself is not
// throttled for them.
func TestTwoClientsBehindTrustedProxy(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.TrustedProxies = []string{"127.0.0.1", "::1"}
		c.ClientIP.Header = "X-Real-IP"
		c.RateLimit = config.RateLimit{Enabled: true, PerMinute: 2, Burst: 2, RequestsPerMinute: 600, RequestsBurst: 100,
			MaxTrackedClients: 1000, PrefixMultiplier: 8}
	})
	create := func(ip string) int {
		return e.do("POST", "/api/secrets", secretBody(nil), "X-Real-IP", ip).status
	}
	for range 2 {
		if st := create("198.51.100.1"); st != 201 {
			t.Fatalf("client 1: %d", st)
		}
	}
	if st := create("198.51.100.1"); st != 429 {
		t.Fatalf("client 1 over its budget: %d", st)
	}
	for range 2 { // client 2 has a budget of its own
		if st := create("198.51.100.2"); st != 201 {
			t.Fatalf("client 2: %d", st)
		}
	}
	// A spoofed X-Forwarded-For is not the configured header: ignored.
	if st := e.do("POST", "/api/secrets", secretBody(nil), "X-Real-IP", "198.51.100.1", "X-Forwarded-For", "203.0.113.50").status; st != 429 {
		t.Fatalf("XFF changed the bucket: %d", st)
	}
	ips := map[string]int{}
	for _, ev := range e.audit.events() {
		if ev.Type == events.SecretCreated {
			ips[ev.IP]++
		}
	}
	if ips["198.51.100.1"] != 2 || ips["198.51.100.2"] != 2 || len(ips) != 2 {
		t.Fatalf("audit IPs %v", ips)
	}
}

// The address is resolved once per request and stored in its context.
func TestClientIPResolvedOnce(t *testing.T) {
	t.Parallel()

	s := ipServer(t, []string{"10.0.0.0/8"}, "", "")
	var seen string
	h := s.requestID(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Forwarded-For", "6.6.6.6") // changing the header later changes nothing
		seen = s.clientIP(r)
	}))
	h.ServeHTTP(httptest.NewRecorder(), ipReq(t, "10.0.0.1:1", "X-Forwarded-For", "198.51.100.7"))
	if seen != "198.51.100.7" {
		t.Fatalf("got %s", seen)
	}
}
