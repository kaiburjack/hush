package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// identity is the minimal auth setup restricted recipients / smtp need.
func identity(c *Config) {
	c.Auth.Enabled, c.Auth.Mock, c.Addr, c.PublicURL = true, true, "127.0.0.1:1", "http://localhost:1"
	c.Auth.SessionKey = strings.Repeat("k", 32)
	c.Auth.AllowedDomains = []string{"example.com"}
}

func smtpOn(c *Config) { c.SMTP.Host, c.SMTP.From = "mail.example.com", "hush@example.com" }

func TestValidateParityErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cert := filepath.Join(dir, "c.pem")
	writeFile(t, cert, []byte("x"), 0o600)
	cases := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"links_url relative", func(c *Config) { c.LinksURL = "/x" }, "links_url"},
		{"links_url scheme", func(c *Config) { c.LinksURL = "javascript:alert(1)" }, "links_url"},
		{"tls cert only", func(c *Config) { c.TLS.Cert = cert }, "set together"},
		{"tls key only", func(c *Config) { c.TLS.Key = cert }, "set together"},
		{"tls missing file", func(c *Config) { c.TLS.Cert, c.TLS.Key = cert, filepath.Join(dir, "nope") }, "tls:"},
		{"min_expiry zero", func(c *Config) { c.Policy.MinExpiry = 0 }, "min_expiry"},
		{"min_expiry over max", func(c *Config) { c.Policy.MinExpiry = c.Limits.MaxExpiry + 1 }, "min_expiry"},
		{"force_expiry negative", func(c *Config) { c.Policy.ForceExpiry = -1 }, "force_expiry"},
		{"force_expiry over max", func(c *Config) { c.Policy.ForceExpiry = c.Limits.MaxExpiry + 1 }, "force_expiry"},
		{"force_expiry not preset", func(c *Config) { c.Limits.AllowCustomExpiry, c.Policy.ForceExpiry = false, Duration(2*time.Hour) }, "force_expiry must be one of"},
		{"privacy url", func(c *Config) { c.UI.PrivacyNoticeURL = "ftp://x" }, "ui.privacy_notice_url"},
		{"imprint url", func(c *Config) { c.UI.ImprintURL = "imprint" }, "ui.imprint_url"},
		{"require_for_all no auth", func(c *Config) { c.Auth.RequireForAll = true }, "require_for_all"},
		{"logout_redirect no auth", func(c *Config) { c.Auth.LogoutRedirect = true }, "logout_redirect"},
		{"api token no auth", func(c *Config) { c.Auth.APITokens = []string{"ci:" + strings.Repeat("s", 16)} }, "api_tokens require"},
		{"api token open create", func(c *Config) {
			identity(c)
			c.Auth.RequireForCreate = false
			c.Auth.APITokens = []string{"ci:" + strings.Repeat("s", 16)}
		}, "api_tokens require"},
		{"api token format", func(c *Config) { identity(c); c.Auth.APITokens = []string{"no-colon"} }, "name:secret"},
		{"api token name", func(c *Config) { identity(c); c.Auth.APITokens = []string{"bad name:" + strings.Repeat("s", 16)} }, "name:secret"},
		{"api token short", func(c *Config) { identity(c); c.Auth.APITokens = []string{"ci:short"} }, "at least 16"},
		{"api token dup name", func(c *Config) {
			identity(c)
			c.Auth.APITokens = []string{"ci:" + strings.Repeat("a", 16), "ci:" + strings.Repeat("b", 16)}
		}, "duplicate"},
		{"api token dup secret", func(c *Config) {
			identity(c)
			c.Auth.APITokens = []string{"a:" + strings.Repeat("a", 16), "b:" + strings.Repeat("a", 16)}
		}, "duplicate"},
		{"restricted no auth", func(c *Config) { c.RestrictedRecipients.Enabled = true }, "restricted_recipients requires auth.enabled"},
		{"restricted no key", func(c *Config) { identity(c); c.Auth.SessionKey = ""; c.RestrictedRecipients.Enabled = true }, "fixed auth.session_key"},
		{"restricted unverified", func(c *Config) {
			identity(c)
			c.Auth.RequireVerified = false
			c.RestrictedRecipients.Enabled = true
		}, "require_verified_email"},
		{"codes without restricted", func(c *Config) { identity(c); smtpOn(c); c.RestrictedRecipients.EmailCodes = true }, "requires restricted_recipients.enabled"},
		{"codes without smtp", func(c *Config) {
			identity(c)
			c.RestrictedRecipients.Enabled, c.RestrictedRecipients.EmailCodes = true, true
		}, "requires smtp.host"},
		{"codes without domains", func(c *Config) {
			identity(c)
			smtpOn(c)
			c.Auth.AllowedDomains = nil
			c.RestrictedRecipients.Enabled, c.RestrictedRecipients.EmailCodes = true, true
		}, "requires auth.allowed_domains"},
		{"smtp no auth", func(c *Config) { smtpOn(c) }, "smtp (email notifications) requires auth.enabled"},
		{"smtp from", func(c *Config) { identity(c); smtpOn(c); c.SMTP.From = "not an address" }, "smtp.from"},
		{"smtp from crlf", func(c *Config) { identity(c); smtpOn(c); c.SMTP.From = "a@b.c\r\nBcc: x@y.z" }, "smtp.from"},
		{"smtp port", func(c *Config) { identity(c); smtpOn(c); c.SMTP.Port = 70000 }, "smtp.port"},
		{"smtp host", func(c *Config) { identity(c); smtpOn(c); c.SMTP.Host = "smtp://x" }, "smtp.host"},
		{"smtp tls", func(c *Config) { c.SMTP.TLS = "ssl" }, "smtp.tls"},
		{"note length", func(c *Config) { c.Requests.MaxNoteLength = 10001 }, "max_note_length"},
		{"note length negative", func(c *Config) { c.Requests.MaxNoteLength = -1 }, "max_note_length"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := Default()
			tc.mut(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestValidateParityOK(t *testing.T) {
	t.Parallel()

	cert, key := writeKeyPair(t)
	cases := map[string]func(*Config){
		"links_url": func(c *Config) { c.LinksURL = "https://share.example.com" },
		"tls":       func(c *Config) { c.TLS.Cert, c.TLS.Key = cert, key },
		"force preset": func(c *Config) {
			c.Policy.ForceExpiry, c.Policy.ForceOneTime = Duration(time.Hour), true
		},
		"force custom": func(c *Config) {
			c.Limits.AllowCustomExpiry, c.Policy.ForceExpiry = true, Duration(90*time.Minute)
		},
		"everything": func(c *Config) {
			identity(c)
			smtpOn(c)
			c.Auth.RequireForAll, c.Auth.LogoutRedirect = true, true
			c.Auth.APITokens = []string{"ci:" + strings.Repeat("s", 16), "deploy.bot:" + strings.Repeat("t", 20)}
			c.RestrictedRecipients.Enabled, c.RestrictedRecipients.EmailCodes = true, true
			c.SMTP.TLS, c.SMTP.Port = "none", 2525
			c.Requests.MaxNoteLength = 0
		},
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

func TestAllowedExpiry(t *testing.T) {
	t.Parallel()

	h := time.Hour
	cases := []struct {
		name string
		mut  func(*Config)
		d    time.Duration
		want bool
	}{
		{"preset", nil, h, true},
		{"not preset", func(c *Config) { c.Limits.AllowCustomExpiry = false }, 2 * h, false},
		{"custom ok", func(c *Config) { c.Limits.AllowCustomExpiry = true }, 2 * h, true},
		{"custom below min", func(c *Config) { c.Limits.AllowCustomExpiry, c.Policy.MinExpiry = true, Duration(10*time.Minute) }, 5 * time.Minute, false},
		{"custom at min", func(c *Config) { c.Limits.AllowCustomExpiry, c.Policy.MinExpiry = true, Duration(10*time.Minute) }, 10 * time.Minute, true},
		{"custom over max", func(c *Config) { c.Limits.AllowCustomExpiry = true }, c0().Limits.MaxExpiry.D() + time.Second, false},
		{"forced match", func(c *Config) { c.Policy.ForceExpiry = Duration(24 * h) }, 24 * h, true},
		{"forced other preset", func(c *Config) { c.Policy.ForceExpiry = Duration(24 * h) }, h, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := Default()
			if tc.mut != nil {
				tc.mut(&c)
			}
			if got := c.AllowedExpiry(tc.d); got != tc.want {
				t.Fatalf("AllowedExpiry(%v) = %v", tc.d, got)
			}
		})
	}
}

func c0() Config { return Default() }

func TestSMTPEffectivePort(t *testing.T) {
	t.Parallel()

	for mode, want := range map[string]int{"starttls": 587, "implicit": 465, "none": 25} {
		if got := (SMTP{TLS: mode}).EffectivePort(); got != want {
			t.Errorf("%s: %d", mode, got)
		}
	}
	if (SMTP{TLS: "none", Port: 2525}).EffectivePort() != 2525 {
		t.Error("explicit port ignored")
	}
}

func TestParityDefaults(t *testing.T) {
	t.Parallel()

	c := Default()
	if !c.Policy.DefaultOneTime || !c.Policy.DefaultReadReceipt || c.Policy.MinExpiry.D() != time.Minute ||
		!c.UI.HelpPage || !c.UI.ThemeSwitcher || !c.UI.LanguageSwitcher || !c.UI.PasswordGenerator || c.SMTP.TLS != "starttls" ||
		c.Requests.MaxNoteLength != 1000 || c.RestrictedRecipients.Enabled || c.SMTP.Enabled() {
		t.Fatalf("defaults: %+v %+v %+v", c.Policy, c.UI, c.SMTP)
	}
}
