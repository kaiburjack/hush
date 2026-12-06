package config

import (
	"path/filepath"
	"strings"
	"testing"
)

// security.*: both layers on by default, off from YAML or HUSH_SECURITY_*.
func TestSecurityKeys(t *testing.T) {
	t.Parallel()

	if d := Default().Security; !d.Landlock || !d.Seccomp {
		t.Fatalf("defaults: %+v", d)
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	writeFile(t, p, []byte("security: {landlock: false}\n"), 0o600)
	cfg, err := testEnv{}.load(p)
	if err != nil || cfg.Security.Landlock || !cfg.Security.Seccomp {
		t.Fatalf("yaml: %+v %v", cfg.Security, err)
	}
	env := testEnv{}
	env.set("HUSH_SECURITY_LANDLOCK", "true")
	env.set("HUSH_SECURITY_SECCOMP", "false")
	if cfg, err = env.load(p); err != nil || !cfg.Security.Landlock || cfg.Security.Seccomp {
		t.Fatalf("env: %+v %v", cfg.Security, err)
	}
	env.set("HUSH_SECURITY_SECCOMP", "maybe")
	if _, err = env.load(p); err == nil || !strings.Contains(err.Error(), "HUSH_SECURITY_SECCOMP") {
		t.Fatalf("bad env value: %v", err)
	}
}
