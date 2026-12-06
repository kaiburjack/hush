package config

import (
	"strings"
	"testing"
	"time"
)

// V1: public_url and links_url are canonical origins.
func TestCanonicalOrigin(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{ //nolint:gosec // G101: URLs with userinfo are test inputs, not credentials
		"https://secrets.example.com":       "https://secrets.example.com",
		"HTTPS://Secrets.Example.COM/":      "https://secrets.example.com",
		"http://localhost:1337":             "http://localhost:1337",
		"https://[2001:DB8::1]:8443":        "https://[2001:db8::1]:8443",
		"  https://secrets.example.com/  ":  "https://secrets.example.com",
		"https://secrets.example.com:8443/": "https://secrets.example.com:8443",
	} {
		if got, err := CanonicalOrigin(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"https://host/app", "https://host:443", "http://host:80", "https://host/?q=1", "https://host/?", "https://host/#f",
		"https://u:p@host", "https://u@host", "ftp://host", "/relative", "host", "https://", "https://host:", "https://host:99999",
		"https://host/%2e", "javascript:alert(1)",
	} {
		if got, err := CanonicalOrigin(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
	c := Default()
	c.PublicURL, c.LinksURL = "HTTPS://Secrets.Example.com/", "https://Links.Example.com"
	if err := c.Validate(); err != nil || c.PublicURL != "https://secrets.example.com" || c.LinksURL != "https://links.example.com" {
		t.Fatalf("%v %q %q", err, c.PublicURL, c.LinksURL)
	}
	c.LinksURL = "https://links.example.com/sub"
	if c.Validate() == nil {
		t.Fatal("links_url with a path accepted")
	}
}

// V8 / V13: further config checks.
func TestValidateV8Checks(t *testing.T) {
	t.Parallel()

	for name, mut := range map[string]func(*Config){
		"default > max":        func(c *Config) { c.Limits.DefaultExpiry = Duration(31 * 24 * time.Hour) },
		"default not preset":   func(c *Config) { c.Limits.AllowCustomExpiry, c.Limits.DefaultExpiry = false, Duration(2*time.Hour) },
		"retention negative":   func(c *Config) { c.Receipts.Retention = Duration(-time.Hour) },
		"session ttl 0":        func(c *Config) { c.Auth.SessionTTL = 0 },
		"secret bytes too big": func(c *Config) { c.Limits.MaxSecretBytes = 1<<20 + 1 },
		"expiries unsorted":    func(c *Config) { c.Limits.Expiries = []Duration{Duration(24 * time.Hour), Duration(time.Hour)} },
		"expiries duplicate":   func(c *Config) { c.Limits.Expiries = []Duration{Duration(time.Hour), Duration(time.Hour)} },
		"smtp host with port":  func(c *Config) { c.SMTP.Host = "mail.example.com:587" },
		"redis empty prefix": func(c *Config) {
			c.Database = Database{Driver: "redis", URL: "redis://r:6379", ConnMaxIdleTime: Duration(time.Minute)}
		},
		"custom css dotdot":       func(c *Config) { c.Theme.CustomCSS = "../etc/x.css" },
		"custom css absolute":     func(c *Config) { c.Theme.CustomCSS = "/etc/x.css" },
		"min expiry below 1m":     func(c *Config) { c.Policy.MinExpiry = Duration(30 * time.Second) },
		"public url path":         func(c *Config) { c.PublicURL = "https://h/app" },
		"public url default port": func(c *Config) { c.PublicURL = "https://h:443" },
	} {
		c := Default()
		mut(&c)
		err := c.Validate()
		if err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), "redis://") {
			t.Errorf("%s: error echoes the URL", name)
		}
	}
	c := Default()
	c.Theme.CustomCSS = "css/custom.css"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
