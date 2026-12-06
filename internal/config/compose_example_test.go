package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestComposeExampleValidates loads examples/compose/hush.yaml the way the
// compose stack does: non-secret settings from env, secrets from files
// (here a temp dir standing in for /run/secrets).
func TestComposeExampleValidates(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "compose", "hush.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"redis_password", "s3_secret_key"} {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(string(raw), "/run/secrets/") {
		t.Fatal("example no longer reads secrets from /run/secrets")
	}
	cfgPath := filepath.Join(dir, "hush.yaml")
	if err = os.WriteFile(cfgPath, []byte(strings.ReplaceAll(string(raw), "/run/secrets/", dir+"/")), 0o600); err != nil { //nolint:gosec // G703: the path is t.TempDir()/hush.yaml; only the written bytes come from a read file
		t.Fatal(err)
	}
	env.set("PUBLIC_URL", "https://hush.example.com")
	env.set("S3_BUCKET", "hush")
	cfg, err := env.load(cfgPath)
	if err != nil {
		t.Fatalf("compose example config: %v", err)
	}
	if cfg.Database.Driver != "redis" || cfg.Files.Driver != "s3" {
		t.Fatalf("unexpected drivers: %q / %q", cfg.Database.Driver, cfg.Files.Driver)
	}
	if cfg.Database.Password != strings.Repeat("ab", 32) {
		t.Fatal("database.password_file was not read (or its trailing newline was kept)")
	}
	if cfg.Files.S3.SecretKey != strings.Repeat("ab", 32) {
		t.Fatal("files.s3.secret_key_file was not read")
	}
	if strings.Contains(string(raw), "password:") || strings.Contains(string(raw), "secret_key:") {
		t.Fatal("example must not contain inline secrets")
	}
}
