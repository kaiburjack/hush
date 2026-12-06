package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultIsValidAndSafe(t *testing.T) {
	t.Parallel()

	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Metrics.Enabled {
		t.Error("metrics must be off by default (public /metrics)")
	}
	if !c.Auth.RequireVerified || !c.Auth.RequireForCreate {
		t.Error("auth defaults must be strict")
	}
	if len(c.TrustedProxies) != 0 {
		t.Error("no proxies trusted by default")
	}
	if !c.RateLimit.Enabled {
		t.Error("rate limit on by default")
	}
	if c.Limits.DefaultExpiry.D() > c.Limits.MaxExpiry.D() {
		t.Error("default expiry above max")
	}
}

func TestValidateErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"driver", func(c *Config) { c.Database.Driver = "mysql" }, "database.driver"},
		{"redis url", func(c *Config) { c.Database.Driver = "redis" }, "database.url"},
		{"files driver", func(c *Config) { c.Files.Driver = "ftp" }, "files.driver"},
		{"s3 bucket", func(c *Config) { c.Files.Driver = "s3"; c.Files.S3.Endpoint = "s3.local" }, "files.s3"},
		{"s3 endpoint", func(c *Config) { c.Files.Driver = "s3"; c.Files.S3.Bucket = "b" }, "files.s3"},
		{"secret limit", func(c *Config) { c.Limits.MaxSecretBytes = 0 }, "limits.max_secret_bytes must be positive"},
		{"file limit", func(c *Config) { c.Limits.MaxFileBytes = -1 }, "limits.max_file_bytes must be positive"},
		{"no expiries", func(c *Config) { c.Limits.Expiries = nil }, "must not be empty"},
		{"expiry zero", func(c *Config) { c.Limits.Expiries = []Duration{0} }, "outside"},
		{"expiry negative", func(c *Config) { c.Limits.Expiries = []Duration{Duration(-time.Hour)} }, "outside"},
		{"expiry over max", func(c *Config) { c.Limits.Expiries = []Duration{Duration(60 * 24 * time.Hour)} }, "outside"},
		{"oidc issuer", func(c *Config) { c.Auth.Enabled = true; c.PublicURL = "https://x.test"; c.Auth.ClientID = "id" }, "auth.issuer"},
		{"oidc client", func(c *Config) { c.Auth.Enabled = true; c.PublicURL = "https://x.test"; c.Auth.Issuer = "https://idp" }, "auth.issuer"},
		{"oidc public url", func(c *Config) { c.Auth.Enabled = true; c.Auth.Issuer = "https://idp"; c.Auth.ClientID = "id" }, "public_url is required"},
		{"mock on public addr", func(c *Config) { c.Auth.Enabled, c.Auth.Mock = true, true; c.Addr = ":1337" }, "loopback"},
		{"mock with bad addr", func(c *Config) { c.Auth.Enabled, c.Auth.Mock = true, true; c.Addr = "nonsense" }, "loopback"},
		{"mock public url", func(c *Config) {
			c.Auth.Enabled, c.Auth.Mock = true, true
			c.Addr, c.PublicURL = "127.0.0.1:1", "https://secrets.example.com"
		}, "localhost public_url"},
		{"mock public url on 0.0.0.0", func(c *Config) {
			c.Auth.Enabled, c.Auth.Mock = true, true
			c.Addr, c.PublicURL = "127.0.0.1:1", "http://0.0.0.0:1"
		}, "localhost public_url"},
		{"verified claim email", func(c *Config) { c.Auth.VerifiedEmailClaim = "email" }, "verified_email_claim"},
		{"verified claim name", func(c *Config) { c.Auth.VerifiedEmailClaim = "name" }, "provider-asserted"},
		{"verified claim preferred_username", func(c *Config) { c.Auth.VerifiedEmailClaim = "preferred_username" }, "provider-asserted"},
		{"verified claim upn (case)", func(c *Config) { c.Auth.VerifiedEmailClaim = "UPN" }, "provider-asserted"},
		{"verified claim sub", func(c *Config) { c.Auth.VerifiedEmailClaim = "sub" }, "provider-asserted"},
		{"smtp none with credentials", func(c *Config) {
			smtpBase(c)
			c.SMTP.TLS, c.SMTP.Host, c.SMTP.User, c.SMTP.Password = "none", "mail.example.com", "u", "p"
		}, "cleartext"},
		{"smtp none with password only", func(c *Config) {
			smtpBase(c)
			c.SMTP.TLS, c.SMTP.Host, c.SMTP.Password = "none", "mail.example.com", "p"
		}, "cleartext"},
		{"trusted proxies v4 any", func(c *Config) { c.TrustedProxies = []string{"0.0.0.0/0"} }, "too broad"},
		{"trusted proxies v6 any", func(c *Config) { c.TrustedProxies = []string{"::/0"} }, "too broad"},
		{"trusted proxies /7", func(c *Config) { c.TrustedProxies = []string{"10.0.0.0/7"} }, "too broad"},
		{"trusted proxies v6 /31", func(c *Config) { c.TrustedProxies = []string{"2001:db8::/31"} }, "too broad"},
		{"trusted proxies v4-mapped any", func(c *Config) { c.TrustedProxies = []string{"::ffff:0.0.0.0/96"} }, "too broad"},
		{"trusted proxies garbage", func(c *Config) { c.TrustedProxies = []string{"proxy.local"} }, "not an IP"},
		{"http public url with auth", func(c *Config) {
			c.Auth.Enabled, c.Auth.Issuer, c.Auth.ClientID, c.PublicURL = true, "https://idp", "id", "http://secrets.example.com"
		}, "public_url must be https"},
		{"mock without public url", func(c *Config) { c.Auth.Enabled, c.Auth.Mock, c.Addr = true, true, "127.0.0.1:1" }, "auth.mock requires a localhost public_url"},
		{"mock behind proxy", func(c *Config) {
			c.Auth.Enabled, c.Auth.Mock = true, true
			c.Addr, c.PublicURL, c.TrustedProxies = "127.0.0.1:1", "http://localhost:1", []string{"127.0.0.1"}
		}, "trusted_proxies"},
		{"webhook http public host", func(c *Config) {
			c.Webhooks = []Webhook{{URL: "http://hooks.example.com/x", Secret: strings.Repeat("s", 16)}}
		}, "must be https"},
		{"webhook no host", func(c *Config) { c.Webhooks = []Webhook{{URL: "https:///x", Secret: strings.Repeat("s", 16)}} }, "webhooks[0].url"},
		{"negative transfer cap", func(c *Config) { c.Limits.MaxConcurrentTransfersPerIP = -1 }, "max_concurrent_transfers_per_ip"},
		{"negative min rate", func(c *Config) { c.Limits.MinTransferBytesPerSec = -1 }, "min_transfer_bytes_per_sec"},
		{"short session key", func(c *Config) { c.Auth.SessionKey = "short" }, "session_key"},
		{"relative public url", func(c *Config) { c.PublicURL = "/relative" }, "absolute http(s) URL"},
		{"schemeless public url", func(c *Config) { c.PublicURL = "secrets.example.com" }, "absolute http(s) URL"},
		{"theme mode", func(c *Config) { c.Theme.Mode = "neon" }, "theme.mode"},
		{"webhook scheme", func(c *Config) { c.Webhooks = []Webhook{{URL: "ftp://x", Secret: strings.Repeat("s", 16)}} }, "webhooks[0].url"},
		{"webhook unparsable", func(c *Config) { c.Webhooks = []Webhook{{URL: "http://[::1", Secret: strings.Repeat("s", 16)}} }, "webhooks[0].url"},
		{"webhook secret", func(c *Config) { c.Webhooks = []Webhook{{URL: "https://x", Secret: "short"}} }, "webhooks[0].secret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := Default()
			tc.mut(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateAcceptsGoodVariants(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*Config){
		"files disabled ignores driver": func(c *Config) { c.Files.Enabled, c.Files.Driver = false, "ftp" },
		"s3 complete":                   func(c *Config) { c.Files.Driver = "s3"; c.Files.S3.Endpoint, c.Files.S3.Bucket = "s3.local", "b" },
		"redis":                         func(c *Config) { c.Database.Driver, c.Database.URL = "redis", "redis://localhost:6379" },
		"oidc complete": func(c *Config) {
			c.Auth.Enabled, c.Auth.Issuer, c.Auth.ClientID, c.PublicURL = true, "https://idp", "id", "https://s.test"
			c.Auth.SessionKey = strings.Repeat("k", 32)
		},
		"mock localhost url": func(c *Config) {
			c.Auth.Enabled, c.Auth.Mock, c.Addr, c.PublicURL = true, true, "127.0.0.1:1", "http://localhost:1"
		},
		"mock ipv6": func(c *Config) {
			c.Auth.Enabled, c.Auth.Mock, c.Addr, c.PublicURL = true, true, "[::1]:1", "http://[::1]:1"
		},
		"claim xms_edov": func(c *Config) { c.Auth.VerifiedEmailClaim = "xms_edov" },
		"webhook ok": func(c *Config) {
			c.Webhooks = []Webhook{{URL: "https://hooks.example.com/x", Secret: strings.Repeat("s", 16)}}
		},
		"webhook http loopback": func(c *Config) {
			c.Webhooks = []Webhook{{URL: "http://127.0.0.1:9/x", Secret: strings.Repeat("s", 16)}, {URL: "http://localhost/x", Secret: strings.Repeat("s", 16)}}
		},
		"webhook http insecure": func(c *Config) {
			c.Webhooks = []Webhook{{URL: "http://hooks.local/x", Secret: strings.Repeat("s", 16), Insecure: true}}
		},
		"smtp none without credentials": func(c *Config) { smtpBase(c); c.SMTP.TLS = "none" },
		"smtp none with credentials on loopback": func(c *Config) {
			smtpBase(c)
			c.SMTP.TLS, c.SMTP.Host, c.SMTP.User, c.SMTP.Password = "none", "127.0.0.1", "u", "p"
		},
		"smtp starttls with credentials": func(c *Config) { smtpBase(c); c.SMTP.User, c.SMTP.Password = "u", "p" },
		"trusted proxies narrow":         func(c *Config) { c.TrustedProxies = []string{"10.0.0.0/8", "192.0.2.7", "2001:db8::/32", "::1"} },
		"http public url on loopback with auth": func(c *Config) {
			c.Auth.Enabled, c.Auth.Issuer, c.Auth.ClientID, c.PublicURL = true, "https://idp", "id", "http://127.0.0.1:8080"
		},
		"http public url without auth":    func(c *Config) { c.PublicURL = "http://secrets.example.com" },
		"mock disabled auth ignores addr": func(c *Config) { c.Auth.Mock, c.Addr = true, ":1337" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := Default()
			mut(&c)
			if err := c.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateReportsAllErrors(t *testing.T) {
	t.Parallel()

	c := Default()
	c.Database.Driver, c.Theme.Mode, c.Auth.SessionKey = "x", "y", "z"
	err := c.Validate()
	for _, want := range []string{"database.driver", "theme.mode", "session_key"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

func TestParseDurationTable(t *testing.T) {
	t.Parallel()

	good := map[string]time.Duration{
		"1h": time.Hour, "90m": 90 * time.Minute, "1h30m": 90 * time.Minute, "7d": 7 * 24 * time.Hour,
		"2w": 14 * 24 * time.Hour, "0.5w": 84 * time.Hour, "1.5d": 36 * time.Hour, "0d": 0, "30s": 30 * time.Second,
	}
	for in, want := range good {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("%q: %v %v, want %v", in, got, err, want)
		}
	}
	// Surrounding whitespace is trimmed.
	if got, err := ParseDuration(" 7d "); err != nil || got != 7*24*time.Hour {
		t.Errorf("%q: %v %v", " 7d ", got, err)
	}
	for _, in := range []string{"", "d", "w", "xd", "1x", "7dd", "1wd", "5xyzd", "1 d", "Infd", "NaNd", "1e300d", "--1d", "1d2h"} {
		if got, err := ParseDuration(in); err == nil {
			t.Errorf("%q accepted as %v", in, got)
		}
	}
}

func TestDurationYAML(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "c.yaml")
	writeFile(t, p, []byte("limits:\n  max_expiry: 2w\n  expiries: [1h, 1d]\n  default_expiry: 1d\nauth:\n  session_ttl: 90m\n"), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Limits.MaxExpiry.D() != 14*24*time.Hour || len(c.Limits.Expiries) != 2 || c.Limits.Expiries[1].D() != 24*time.Hour || c.Auth.SessionTTL.D() != 90*time.Minute {
		t.Fatalf("parsed %+v", c.Limits)
	}
	writeFile(t, p, []byte("limits:\n  max_expiry: forever\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("bad duration accepted")
	}
	writeFile(t, p, []byte("limits:\n  max_expiry: [1, 2]\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("non-scalar duration accepted")
	}
}

func TestEnvOverrides(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	vars := map[string]string{
		"HUSH_ADDR": "127.0.0.1:9999", "HUSH_PUBLIC_URL": "https://env.example.com", "HUSH_DATABASE_DRIVER": "redis",
		"HUSH_DATABASE_PATH": "/tmp/x.db", "HUSH_DATABASE_URL": "redis://r:6379/1", "HUSH_OIDC_CLIENT_SECRET": "cs",
		"HUSH_SESSION_KEY": strings.Repeat("s", 40),
	}
	for k, v := range vars {
		env.set(k, v)
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	writeFile(t, p, []byte("addr: \":1\"\ndatabase:\n  driver: sqlite\n"), 0o600)
	c, err := env.load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != "127.0.0.1:9999" || c.PublicURL != "https://env.example.com" || c.Database.Driver != "redis" ||
		c.Database.Path != "/tmp/x.db" || c.Database.URL != "redis://r:6379/1" || c.Auth.ClientSecret != "cs" || len(c.Auth.SessionKey) != 40 {
		t.Fatalf("env overrides not applied: %+v", c)
	}
	// Overrides also apply without a config file, and are validated.
	env.set("HUSH_DATABASE_DRIVER", "bogus")
	if _, err := env.load(""); err == nil || !strings.Contains(err.Error(), "database.driver") {
		t.Fatalf("invalid override not validated: %v", err)
	}
}

func TestLoadEdgeCases(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		writeFile(t, p, []byte(body), 0o600)
		return p
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Error("missing file accepted")
	}
	if c, err := Load(write("empty.yaml", "")); err != nil || c.Addr != Default().Addr {
		t.Errorf("empty file: %v", err)
	}
	if c, err := Load(write("comments.yaml", "# only a comment\n# ${UNSET_IN_COMMENT_ONLY}\n")); err != nil || c.Addr != Default().Addr {
		t.Errorf("comment-only file: %v", err)
	}
	if _, err := Load(write("bad.yaml", "addr: [unclosed\n")); err == nil {
		t.Error("syntax error accepted")
	}
	if _, err := Load(write("nested.yaml", "auth:\n  enabeld: true\n")); err == nil || !strings.Contains(err.Error(), "enabeld") {
		t.Errorf("unknown nested key: %v", err)
	}
	if _, err := Load(write("webhook.yaml", "webhooks:\n  - url: https://x\n    secret: 0123456789abcdef\n    evnts: []\n")); err == nil {
		t.Error("unknown key inside a list item accepted")
	}
	// Default values survive when only some keys are set.
	c, err := Load(write("partial.yaml", "theme:\n  app_name: Vault\n"))
	if err != nil || c.Theme.AppName != "Vault" || c.Theme.PrimaryColor != Default().Theme.PrimaryColor {
		t.Errorf("partial merge: %+v %v", c.Theme, err)
	}
}

func TestEnvExpansionStyles(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	env.set("HUSH_T_NUM", "123")
	env.set("HUSH_T_BOOL", "true")
	env.set("HUSH_T_HOST", "secrets.example.com")
	env.set("HUSH_T_HASH", "pa#ss: word")
	env.set("HUSH_T_EMPTY", "")
	p := filepath.Join(t.TempDir(), "c.yaml")
	writeFile(t, p, []byte(strings.Join([]string{
		`public_url: https://${HUSH_T_HOST}/`,
		`read_only: ${HUSH_T_BOOL}`,
		`theme:`,
		`  app_name: '${HUSH_T_NUM}'`, // quoted: stays a string
		`  footer: ${HUSH_T_HASH}`,    // '#' and ': ' must not be reinterpreted
		`  logo_url: "${HUSH_T_EMPTY}"`,
		`rate_limit:`,
		`  burst: ${HUSH_T_NUM}`, // plain: re-resolved as a number
		`auth:`,
		// Inside flow collections "${" must be quoted (plain "{" opens a mapping).
		`  allowed_domains: ["${HUSH_T_HOST}", "x-${HUSH_T_HOST}"]`,
	}, "\n")), 0o600)
	c, err := env.load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicURL != "https://secrets.example.com" || !c.ReadOnly || c.Theme.AppName != "123" ||
		c.Theme.Footer != "pa#ss: word" || c.Theme.LogoURL != "" || c.RateLimit.Burst != 123 {
		t.Fatalf("expansion: %+v ro=%v burst=%d", c.Theme, c.ReadOnly, c.RateLimit.Burst)
	}
	if len(c.Auth.AllowedDomains) != 2 || c.Auth.AllowedDomains[1] != "x-secrets.example.com" {
		t.Fatalf("domains %v", c.Auth.AllowedDomains)
	}
}

func TestMissingEnvListsAllNames(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "c.yaml")
	writeFile(t, p, []byte("public_url: ${HUSH_NOPE_A}\ntheme:\n  footer: ${HUSH_NOPE_B}\n"), 0o600)
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "HUSH_NOPE_A") || !strings.Contains(err.Error(), "HUSH_NOPE_B") {
		t.Fatalf("err = %v", err)
	}
}

func TestIsLoopback(t *testing.T) {
	t.Parallel()

	for h, want := range map[string]bool{"localhost": true, "127.0.0.1": true, "127.8.9.10": true, "::1": true,
		"": false, "0.0.0.0": false, "example.com": false, "localhost.evil.com": false, "10.0.0.1": false} {
		if isLoopback(h) != want {
			t.Errorf("isLoopback(%q) != %v", h, want)
		}
	}
}

// smtpBase makes SMTP valid apart from the field under test (it needs auth
// and a fixed session key).
func smtpBase(c *Config) {
	c.Auth.Enabled, c.Auth.Issuer, c.Auth.ClientID, c.PublicURL = true, "https://idp", "id", "https://s.test"
	c.Auth.SessionKey = strings.Repeat("k", 32)
	c.SMTP = SMTP{Host: "mail.example.com", From: "hush@example.com", TLS: "starttls"}
}
