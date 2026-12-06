package config

import (
	"strings"
	"testing"
	"time"
)

func TestProxyProtocolDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	d := Default().ProxyProtocol
	if d.Enabled || !d.Required || d.HeaderTimeout.D() != 5*time.Second || len(d.Trusted) != 0 {
		t.Fatalf("defaults %+v", d)
	}
	ok := func(c *Config) {
		c.ProxyProtocol.Enabled, c.ProxyProtocol.Trusted = true, []string{"10.0.0.0/8", "2001:db8::/32", "192.0.2.10"}
	}
	c := Default()
	ok(&c)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		mut  func(*Config)
		want string
	}{
		"empty trusted":    {func(c *Config) { c.ProxyProtocol.Trusted = nil }, "proxy_protocol.trusted must list"},
		"too broad v4":     {func(c *Config) { c.ProxyProtocol.Trusted = []string{"0.0.0.0/0"} }, `proxy_protocol.trusted: "0.0.0.0/0" is too broad`},
		"too broad /7":     {func(c *Config) { c.ProxyProtocol.Trusted = []string{"10.0.0.0/7"} }, "proxy_protocol.trusted"},
		"too broad v6":     {func(c *Config) { c.ProxyProtocol.Trusted = []string{"2001::/16"} }, "proxy_protocol.trusted"},
		"too broad v4in6":  {func(c *Config) { c.ProxyProtocol.Trusted = []string{"::ffff:0.0.0.0/96"} }, "proxy_protocol.trusted"},
		"not an address":   {func(c *Config) { c.ProxyProtocol.Trusted = []string{"lb.example.com"} }, "proxy_protocol.trusted"},
		"timeout 0":        {func(c *Config) { c.ProxyProtocol.HeaderTimeout = 0 }, "proxy_protocol.header_timeout"},
		"timeout negative": {func(c *Config) { c.ProxyProtocol.HeaderTimeout = Duration(-time.Second) }, "proxy_protocol.header_timeout"},
		"timeout over read_header_timeout": {func(c *Config) { c.ProxyProtocol.HeaderTimeout = Duration(11 * time.Second) },
			"proxy_protocol.header_timeout"},
		"mock auth": {func(c *Config) {
			c.Addr, c.Auth.Enabled, c.Auth.Mock, c.PublicURL = "127.0.0.1:1337", true, true, "http://localhost:1337"
		}, "auth.mock cannot be combined with proxy_protocol.enabled"},
	} {
		cc := Default()
		ok(&cc)
		tc.mut(&cc)
		if err := cc.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// Disabled: the timeout is not checked (read_header_timeout may be lower),
	// but listed CIDRs still are.
	c = Default()
	c.HTTP.ReadHeaderTimeout = Duration(2 * time.Second)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.ProxyProtocol.Trusted = []string{"0.0.0.0/0"}
	if c.Validate() == nil {
		t.Fatal("too broad CIDR accepted while disabled")
	}
	// Mock auth stays fine with proxy_protocol disabled.
	c = Default()
	c.Addr, c.Auth.Enabled, c.Auth.Mock, c.PublicURL = "127.0.0.1:1337", true, true, "http://localhost:1337"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestProxyProtocolEnv(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		"HUSH_PROXY_PROTOCOL_ENABLED":        "true",
		"HUSH_PROXY_PROTOCOL_REQUIRED":       "false",
		"HUSH_PROXY_PROTOCOL_HEADER_TIMEOUT": "2s",
		"HUSH_PROXY_PROTOCOL_TRUSTED":        " 10.0.0.0/8, 2001:db8::/32 ,,",
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	c, err := LoadWithEnv("", lookup)
	if err != nil {
		t.Fatal(err)
	}
	p := c.ProxyProtocol
	if !p.Enabled || p.Required || p.HeaderTimeout.D() != 2*time.Second || strings.Join(p.Trusted, "|") != "10.0.0.0/8|2001:db8::/32" {
		t.Fatalf("%+v", p)
	}
	for name, val := range map[string]string{"HUSH_PROXY_PROTOCOL_ENABLED": "yes please", "HUSH_PROXY_PROTOCOL_HEADER_TIMEOUT": "soon"} {
		bad := map[string]string{name: val}
		if _, err := LoadWithEnv("", func(k string) (string, bool) { v, ok := bad[k]; return v, ok }); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s=%q: %v", name, val, err)
		}
	}
	// Enabled without trusted load balancers fails at load.
	only := map[string]string{"HUSH_PROXY_PROTOCOL_ENABLED": "1"}
	if _, err := LoadWithEnv("", func(k string) (string, bool) { v, ok := only[k]; return v, ok }); err == nil || !strings.Contains(err.Error(), "proxy_protocol.trusted") {
		t.Fatalf("enabled without trusted: %v", err)
	}
}
