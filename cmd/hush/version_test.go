package main

import (
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/sandbox"
	"github.com/HBTGmbH/hush/internal/store"
)

// -version prints the build's version and exits without loading a config
// or touching any storage.
func TestVersionFlag(t *testing.T) {
	// Not parallel: replaces the package-level version.
	old := version
	t.Cleanup(func() { version = old })

	for _, v := range []string{"dev", "1.2.3", "0.1.0-rc.1"} {
		version = v
		var out bytes.Buffer
		o := runOpts{
			stdout: &out,
			openStore: func(config.Database) (store.Store, error) {
				t.Error("-version opened the database")
				return store.NewMemory(), nil
			},
			openBlobs: func(config.Files, *blob.Namer) (blob.Store, error) {
				t.Error("-version opened the file store")
				return nil, os.ErrInvalid
			},
		}
		// A config that does not exist: -version must not read it.
		args := []string{"-config", filepath.Join(t.TempDir(), "missing.yaml"), "-version"}
		if code := run(args, o); code != 0 {
			t.Fatalf("%s: exit %d", v, code)
		}
		if got, want := out.String(), "hush "+v+"\n"; got != want {
			t.Errorf("-version printed %q, want %q", got, want)
		}
	}
}

// The startup line reports the version.
func TestStartupSummaryVersion(t *testing.T) {
	// Not parallel: replaces the package-level version.
	old := version
	t.Cleanup(func() { version = old })
	version = "9.8.7"

	kv := startupSummary(slog.New(slog.DiscardHandler), config.Default(), "127.0.0.1:1", "http://x", sandbox.Result{LandlockABI: 6, Seccomp: true})
	if len(kv) < 2 || kv[0] != "version" || kv[1] != "9.8.7" {
		t.Fatalf("startup summary does not lead with the version: %v", kv)
	}
	if kv[len(kv)-2] != "sandbox" || kv[len(kv)-1] != "landlock:v6+seccomp" {
		t.Fatalf("startup summary does not end with the sandbox: %v", kv)
	}
}

// Release builds and the Dockerfile set the version with
// -ldflags "-X main.version=…"; this guards the symbol name.
func TestVersionLdflags(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	// Not parallel: the build is CPU-heavy and would slow down the timing-
	// sensitive parallel tests; sequential tests never overlap with them.

	bin := filepath.Join(t.TempDir(), "hush")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.CommandContext(t.Context(), "go", "build", "-trimpath", //nolint:gosec // fixed tool and package; bin is a test temp path
		"-ldflags", "-X main.version=4.5.6-test", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	out, err := exec.CommandContext(t.Context(), bin, "-version").Output() //nolint:gosec // the binary built above
	if err != nil {
		t.Fatalf("hush -version: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "hush 4.5.6-test" {
		t.Errorf("hush -version = %q", got)
	}
}
