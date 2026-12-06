package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// "version" and "--version" print the build's version (set by release builds
// with -ldflags "-X main.version=…").
func TestVersionCommand(t *testing.T) {
	// Not parallel: replaces the package-level version.
	old := version
	t.Cleanup(func() { version = old })
	version = "1.2.3"

	for _, arg := range []string{"version", "--version"} {
		var out, errb bytes.Buffer
		e := env{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, getenv: func(string) string { return "" },
			homeDir: func() (string, error) { return t.TempDir(), nil }}
		if code := run(t.Context(), []string{arg}, e); code != exitOK {
			t.Fatalf("%s: exit %d, stderr %q", arg, code, errb.String())
		}
		if got := out.String(); got != "hush-cli 1.2.3\n" {
			t.Errorf("%s printed %q", arg, got)
		}
	}
}

// Guards the symbol name used by -ldflags "-X main.version=…".
func TestVersionLdflags(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	// Not parallel: the build is CPU-heavy and would slow down the timing-
	// sensitive parallel tests; sequential tests never overlap with them.

	bin := filepath.Join(t.TempDir(), "hush-cli")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.CommandContext(t.Context(), "go", "build", "-trimpath", //nolint:gosec // fixed tool and package; bin is a test temp path
		"-ldflags", "-X main.version=4.5.6-test", "-o", bin, ".")
	build.Dir = pkgDir
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	out, err := exec.CommandContext(t.Context(), bin, "version").Output() //nolint:gosec // the binary built above
	if err != nil {
		t.Fatalf("hush-cli version: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "hush-cli 4.5.6-test" {
		t.Errorf("hush-cli version = %q", got)
	}
}
