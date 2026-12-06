package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExamplesValidate(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	for _, k := range []string{"REDIS_URL", "S3_ACCESS_KEY", "S3_SECRET_KEY", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "WEBHOOK_SECRET", "CI_API_TOKEN", "SMTP_PASSWORD"} {
		env.set(k, "x-value-that-is-long-enough")
	}
	env.set("REDIS_URL", "redis://localhost:6379/0")
	env.set("SESSION_KEY", strings.Repeat("k", 32))
	for _, f := range []string{"dev.yaml", "production.yaml"} {
		c, err := env.load("../../examples/" + f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if f == "production.yaml" {
			if c.Limits.MaxExpiry.D() != 30*24*time.Hour || len(c.Webhooks) != 1 || c.Auth.AllowedDomains[1] != "example.co.uk" ||
				!c.Security.Landlock || !c.Security.Seccomp {
				t.Fatalf("production parsed wrong: %+v", c)
			}
		}
	}
}

func TestMissingEnvFails(t *testing.T) {
	t.Parallel()

	if _, err := Load("../../examples/production.yaml"); err == nil || !strings.Contains(err.Error(), "unset environment") {
		t.Fatalf("expected unset env error, got %v", err)
	}
}

func TestParseDuration(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]time.Duration{"1h": time.Hour, "7d": 7 * 24 * time.Hour, "2w": 14 * 24 * time.Hour, "1.5d": 36 * time.Hour} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
}

func TestMockAuthOnlyOnLoopback(t *testing.T) {
	t.Parallel()

	for addr, ok := range map[string]bool{"127.0.0.1:1337": true, "localhost:1337": true, "[::1]:1337": true, ":1337": false, "0.0.0.0:1337": false, "10.0.0.5:1337": false} {
		c := Default()
		c.Addr, c.Auth.Enabled, c.Auth.Mock, c.PublicURL = addr, true, true, "http://localhost:1337"
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("addr %s: err=%v, want ok=%v", addr, err, ok)
		}
	}
	c := Default()
	c.Addr, c.Auth.Enabled, c.Auth.Mock, c.PublicURL = "127.0.0.1:1337", true, true, "https://secrets.example.com"
	if c.Validate() == nil {
		t.Error("mock with public hostname accepted")
	}
}

func TestEnvExpansionCannotInjectYAML(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	writeFile(t, p, []byte("public_url: http://localhost:1\n# ${NOT_SET_IN_COMMENT}\ntheme:\n  app_name: ${HUSH_TEST_NAME}\n  footer: \"${HUSH_TEST_NAME}\"\nrate_limit:\n  burst: ${HUSH_TEST_BURST}\n"), 0o600)
	env.set("HUSH_TEST_NAME", "Evil\nread_only: true\n# x")
	env.set("HUSH_TEST_BURST", "7")
	cfg, err := env.load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ReadOnly || cfg.Theme.AppName != "Evil\nread_only: true\n# x" || cfg.Theme.Footer != cfg.Theme.AppName {
		t.Fatalf("injection: readOnly=%v name=%q", cfg.ReadOnly, cfg.Theme.AppName)
	}
	if cfg.RateLimit.Burst != 7 {
		t.Fatalf("burst = %d", cfg.RateLimit.Burst)
	}
}

func TestUnknownKeysRejected(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "c.yaml")
	writeFile(t, p, []byte("trust_proxy: true\n"), 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "trust_proxy") {
		t.Fatalf("want unknown-field error, got %v", err)
	}
}

func TestE2EConfigsValidate(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	dir := t.TempDir()
	env.set("E2E_RUN_DIR", dir)
	env.set("E2E_BRANDING_DIR", dir)
	env.set("E2E_WEBHOOK_SECRET", strings.Repeat("w", 32))
	// split-xsite.yaml names the certificate web/playwright.config.ts makes
	// at e2e runtime: put a real pair where it expects one, so tls.cert /
	// tls.key are validated (and loaded) like every other setting.
	cert, key := writeKeyPair(t)
	for src, dst := range map[string]string{cert: "tls-cert.pem", key: "tls-key.pem"} {
		if err := os.Rename(src, filepath.Join(dir, dst)); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob("../../web/e2e/configs/*.yaml")
	if len(files) == 0 {
		t.Skip("no e2e configs")
	}
	for _, f := range files {
		if _, err := env.load(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestRateLimitMustBePositive(t *testing.T) {
	t.Parallel()

	c := Default()
	c.RateLimit.PerMinute = 0
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "rate_limit") {
		t.Fatalf("got %v", err)
	}
	c.RateLimit.Enabled = false
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Load returns the config as Validate normalised it (canonical public_url),
// not a copy taken before validation.
func TestLoadReturnsValidatedConfig(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte("public_url: \"HTTPS://Secrets.Example.com/\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PublicURL != "https://secrets.example.com" {
		t.Fatalf("public_url = %q, want the canonical origin", cfg.PublicURL)
	}
}

// writeFile writes a test fixture, failing the test on error.
func writeFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

// testEnv replaces t.Setenv in parallel tests: its variables shadow the
// process environment for loads made through it.
type testEnv map[string]string

func (e testEnv) set(k, v string) { e[k] = v }

func (e testEnv) lookup(k string) (string, bool) {
	if v, ok := e[k]; ok {
		return v, true
	}
	return os.LookupEnv(k)
}

func (e testEnv) load(path string) (Config, error) { return LoadWithEnv(path, e.lookup) }
