package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHTTPDefaults(t *testing.T) {
	t.Parallel()

	h := Default().HTTP
	want := map[string][2]time.Duration{
		"idle":     {h.IdleTimeout.D(), 10 * time.Minute},
		"header":   {h.ReadHeaderTimeout.D(), 10 * time.Second},
		"apiRead":  {h.APIReadTimeout.D(), 30 * time.Second},
		"apiWrite": {h.APIWriteTimeout.D(), 60 * time.Second},
		"transfer": {h.TransferIdleTimeout.D(), 60 * time.Second},
		"shutdown": {h.ShutdownTimeout.D(), 30 * time.Second},
		"delay":    {h.ShutdownDelay.D(), 5 * time.Second},
		"drain":    {h.ShutdownDrain.D(), 15 * time.Second},
		"redis":    {Default().Database.ConnMaxIdleTime.D(), 4 * time.Minute},
	}
	for k, v := range want {
		if v[0] != v[1] {
			t.Errorf("%s = %v, want %v", k, v[0], v[1])
		}
	}
	d := Default()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPValidation(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*Config){
		"idle 0":         func(c *Config) { c.HTTP.IdleTimeout = 0 },
		"idle negative":  func(c *Config) { c.HTTP.IdleTimeout = Duration(-time.Second) },
		"idle too long":  func(c *Config) { c.HTTP.IdleTimeout = Duration(2 * time.Hour) },
		"header 0":       func(c *Config) { c.HTTP.ReadHeaderTimeout = 0 },
		"api read 0":     func(c *Config) { c.HTTP.APIReadTimeout = 0 },
		"api write 0":    func(c *Config) { c.HTTP.APIWriteTimeout = 0 },
		"transfer 0":     func(c *Config) { c.HTTP.TransferIdleTimeout = 0 },
		"shutdown 0":     func(c *Config) { c.HTTP.ShutdownTimeout = 0 },
		"delay negative": func(c *Config) { c.HTTP.ShutdownDelay = Duration(-time.Second) },
		"phases too long": func(c *Config) {
			c.HTTP.ShutdownDelay, c.HTTP.ShutdownDrain = Duration(10*time.Second), Duration(20*time.Second)
		},
		"redis idle 0":    func(c *Config) { c.Database.ConnMaxIdleTime = 0 },
		"redis bad url":   func(c *Config) { c.Database.Driver, c.Database.URL = "redis", "redis://user:hunter2@[::1" },
		"redis non-redis": func(c *Config) { c.Database.Driver, c.Database.URL = "redis", "http://user:hunter2@x" },
	}
	for name, mut := range cases {
		c := Default()
		mut(&c)
		err := c.Validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: error echoes the password: %v", name, err)
		}
	}
	c := Default()
	c.HTTP.ShutdownDelay, c.HTTP.ShutdownDrain = 0, 0
	if err := c.Validate(); err != nil {
		t.Errorf("zero delay/drain rejected: %v", err)
	}
}

func TestHTTPEnvOverrides(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	env.set("HUSH_HTTP_IDLE_TIMEOUT", "11m")
	env.set("HUSH_HTTP_READ_HEADER_TIMEOUT", "3s")
	env.set("HUSH_HTTP_API_READ_TIMEOUT", "20s")
	env.set("HUSH_HTTP_API_WRITE_TIMEOUT", "40s")
	env.set("HUSH_HTTP_TRANSFER_IDLE_TIMEOUT", "2m")
	env.set("HUSH_HTTP_SHUTDOWN_TIMEOUT", "1m")
	env.set("HUSH_HTTP_SHUTDOWN_DELAY", "1s")
	env.set("HUSH_HTTP_SHUTDOWN_DRAIN", "2s")
	env.set("HUSH_DATABASE_CONN_MAX_IDLE_TIME", "90s")
	env.set("HUSH_DATABASE_USERNAME", "hush")
	c, err := env.load("")
	if err != nil {
		t.Fatal(err)
	}
	h := c.HTTP
	if h.IdleTimeout.D() != 11*time.Minute || h.ReadHeaderTimeout.D() != 3*time.Second || h.APIReadTimeout.D() != 20*time.Second ||
		h.APIWriteTimeout.D() != 40*time.Second || h.TransferIdleTimeout.D() != 2*time.Minute || h.ShutdownTimeout.D() != time.Minute ||
		h.ShutdownDelay.D() != time.Second || h.ShutdownDrain.D() != 2*time.Second ||
		c.Database.ConnMaxIdleTime.D() != 90*time.Second || c.Database.Username != "hush" {
		t.Fatalf("env overrides not applied: %+v %+v", h, c.Database)
	}
	env.set("HUSH_HTTP_IDLE_TIMEOUT", "soon")
	if _, err := env.load(""); err == nil || !strings.Contains(err.Error(), "HUSH_HTTP_IDLE_TIMEOUT") {
		t.Fatalf("bad duration: %v", err)
	}
}

func writeSecret(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // WriteFile's mode is subject to the umask
		t.Fatal(err)
	}
	return p
}

func TestSecretFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	var warned []string
	l := loader{lookup: os.LookupEnv, warn: func(p string, _ os.FileMode) { warned = append(warned, p) }, dockerDir: dockerSecretsDir}

	key := strings.Repeat("k", 40)
	files := map[string]string{
		"db":      writeSecret(t, dir, "db", "db-pass\n", 0o600),
		"s3":      writeSecret(t, dir, "s3", "s3-secret\r\n", 0o600),
		"oidc":    writeSecret(t, dir, "oidc", "client-secret", 0o600),
		"session": writeSecret(t, dir, "session", key+"\n", 0o600),
		"smtp":    writeSecret(t, dir, "smtp", "smtp-pass\n\n", 0o600), // only one newline is trimmed
		"hook":    writeSecret(t, dir, "hook", "webhook-secret-0123456789\n", 0o600),
		"tokens":  writeSecret(t, dir, "tokens", "# CI tokens\nci:ci-token-0123456789abcdef\n\ndeploy:deploy-token-0123456789ab\n", 0o600),
	}
	cfg := filepath.Join(dir, "hush.yaml")
	writeFile(t, cfg, []byte(`
public_url: https://s.example.com
database: {driver: redis, url: "redis://valkey:6379/0", username: hush, password_file: `+files["db"]+`}
files: {driver: s3, s3: {endpoint: s3.local, bucket: b, access_key: a, secret_key_file: `+files["s3"]+`}}
auth:
  enabled: true
  issuer: https://idp.example.com
  client_id: hush
  client_secret_file: `+files["oidc"]+`
  session_key_file: `+files["session"]+`
  api_tokens: ["inline:inline-token-0123456789"]
  api_tokens_file: `+files["tokens"]+`
smtp: {host: mail.example.com, from: hush@example.com, user: u, password_file: `+files["smtp"]+`}
webhooks:
  - {url: "https://hooks.example.com/x", secret_file: `+files["hook"]+`}
`), 0o600)
	c, err := l.load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c.Database.Password != "db-pass" || c.Files.S3.SecretKey != "s3-secret" || c.Auth.ClientSecret != "client-secret" ||
		c.Auth.SessionKey != key || c.SMTP.Password != "smtp-pass\n" || c.Webhooks[0].Secret != "webhook-secret-0123456789" {
		t.Fatalf("secrets not loaded: %+v", c)
	}
	if strings.Join(c.Auth.APITokens, ",") != "inline:inline-token-0123456789,ci:ci-token-0123456789abcdef,deploy:deploy-token-0123456789ab" {
		t.Fatalf("api tokens %v", c.Auth.APITokens)
	}
	if len(warned) != 0 {
		t.Fatalf("0600 files warned: %v", warned)
	}

	// Both a value and its file: error.
	c2 := Default()
	c2.SMTP.Password, c2.SMTP.PasswordFile = "x", files["smtp"]
	if err := l.resolveSecretFiles(&c2); err == nil || !strings.Contains(err.Error(), "smtp.password and smtp.password_file") {
		t.Fatalf("both set: %v", err)
	}
	// Missing / unreadable file: the setting is named; neither the path
	// (it could hint at a secret's name) nor the content is shown.
	c3 := Default()
	c3.Auth.SessionKeyFile = filepath.Join(dir, "nope")
	if err := l.resolveSecretFiles(&c3); err == nil || err.Error() != "auth.session_key_file: cannot read the file: no such file or directory" {
		t.Fatalf("missing: %v", err)
	}
	unreadable := writeSecret(t, dir, "locked", "top-secret-content", 0o000)
	c4 := Default()
	c4.Database.PasswordFile = unreadable
	if err := l.resolveSecretFiles(&c4); os.Geteuid() != 0 && (err == nil || strings.Contains(err.Error(), "top-secret-content") || strings.Contains(err.Error(), dir) ||
		!strings.Contains(err.Error(), "database.password_file: cannot read the file")) {
		t.Fatalf("unreadable: %v", err)
	}
	c5 := Default()
	c5.Database.PasswordFile = dir // a directory
	if err := l.resolveSecretFiles(&c5); err == nil {
		t.Fatal("directory accepted")
	}
}

func TestSecretFilePermissionWarning(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	var warned []string
	secrets := filepath.Join(dir, "run-secrets")
	if err := os.Mkdir(secrets, 0o700); err != nil {
		t.Fatal(err)
	}
	l := loader{lookup: os.LookupEnv, warn: func(p string, _ os.FileMode) { warned = append(warned, p) }, dockerDir: secrets + "/"}

	open := writeSecret(t, dir, "open", "s3cret", 0o644)
	if _, err := l.readSecretFile("x", open); err != nil || len(warned) != 1 || warned[0] != open {
		t.Fatalf("0644 outside the secrets dir: err=%v warned=%v", err, warned)
	}
	warned = nil
	world := writeSecret(t, dir, "world", "s3cret", 0o604)
	if _, err := l.readSecretFile("x", world); err != nil {
		t.Fatal(err)
	}
	if len(warned) != 1 {
		t.Fatalf("world-readable not warned: %v", warned)
	}
	warned = nil
	docker := writeSecret(t, secrets, "db_password", "s3cret\n", 0o444)
	if v, err := l.readSecretFile("x", docker); err != nil || v != "s3cret" || len(warned) != 0 {
		t.Fatalf("docker secret: %q %v warned=%v", v, err, warned)
	}
}

// P2: log_level is validated; HUSH_LOG_LEVEL overrides it.
func TestLogLevel(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	for lvl, ok := range map[string]bool{"debug": true, "info": true, "warn": true, "error": true, "": false, "trace": false, "INFO": false} {
		c := Default()
		c.LogLevel = lvl
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("%q: %v", lvl, err)
		}
	}
	if Default().LogLevel != "info" {
		t.Fatal("default log level")
	}
	env.set("HUSH_LOG_LEVEL", "warn")
	if c, err := env.load(""); err != nil || c.LogLevel != "warn" {
		t.Fatalf("%v %q", err, c.LogLevel)
	}
	env.set("HUSH_LOG_LEVEL", "loud")
	if _, err := env.load(""); err == nil {
		t.Fatal("unknown level accepted")
	}
}

// P1: policy.prefetch_secret defaults to true; HUSH_POLICY_PREFETCH_SECRET overrides it.
func TestPrefetchSecretEnv(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	if !Default().Policy.PrefetchSecret {
		t.Fatal("default")
	}
	env.set("HUSH_POLICY_PREFETCH_SECRET", "false")
	if c, err := env.load(""); err != nil || c.Policy.PrefetchSecret {
		t.Fatalf("%v %v", err, c.Policy.PrefetchSecret)
	}
	env.set("HUSH_POLICY_PREFETCH_SECRET", "maybe")
	if _, err := env.load(""); err == nil {
		t.Fatal("bad bool accepted")
	}
}

func TestNewLimitsDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	d := Default()
	if d.StartupTimeout.D() != time.Minute || d.HTTP.MaxConnections != 2048 || d.HTTP.MaxConnectionsPerIP != 64 ||
		d.RateLimit.RequestsPerMinute != 600 || d.RateLimit.RequestsBurst != 120 || d.RateLimit.MaxTrackedClients != 100_000 ||
		d.RateLimit.PrefixMultiplier != 8 || d.RateLimit.AggregateIPv4 || d.Limits.BytesPerIPPerHour != 1<<30 ||
		d.Limits.MaxLiveSecretsPerOwner != 1000 || d.Limits.MaxLiveRequestsPerOwner != 100 || d.Limits.MaxTotalBytes != 0 ||
		d.Files.MinFreeBytes != 1<<30 || d.SMTP.MaxPerMinute != 60 || d.Audit.MaxSizeMB != 100 || d.Audit.MaxBackups != 5 {
		t.Fatalf("defaults %+v", d)
	}
	for name, mut := range map[string]func(*Config){
		"startup 0":        func(c *Config) { c.StartupTimeout = 0 },
		"conns 0":          func(c *Config) { c.HTTP.MaxConnections = 0 },
		"per ip > total":   func(c *Config) { c.HTTP.MaxConnectionsPerIP = 4096 },
		"requests 0":       func(c *Config) { c.RateLimit.RequestsPerMinute = 0 },
		"tracked tiny":     func(c *Config) { c.RateLimit.MaxTrackedClients = 10 },
		"multiplier 0":     func(c *Config) { c.RateLimit.PrefixMultiplier = 0 },
		"token rate":       func(c *Config) { c.RateLimit.Tokens = map[string]TokenRate{"ci": {}} },
		"quota negative":   func(c *Config) { c.Limits.BytesPerIPPerHour = -1 },
		"free negative":    func(c *Config) { c.Files.MinFreeBytes = -1 },
		"smtp rate":        func(c *Config) { c.SMTP.MaxPerMinute = -1 },
		"audit rotate neg": func(c *Config) { c.Audit.MaxBackups = -1 },
	} {
		c := Default()
		mut(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
