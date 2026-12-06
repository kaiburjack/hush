package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/server"
	"github.com/HBTGmbH/hush/internal/store"
)

// -export-assets writes the bundle and a manifest without a config, storage
// or the sandbox, and exits non-zero on any problem.
func TestExportAssetsFlag(t *testing.T) {
	t.Parallel()

	static := fstest.MapFS{
		"index.html":       {Data: []byte("<html><head></head></html>")},
		"assets/app-1.js":  {Data: []byte(strings.Repeat("console.log(1);\n", 100))},
		"assets/app-1.css": {Data: []byte("b{}")},
	}
	var out bytes.Buffer
	o := runOpts{
		static: static, stdout: &out,
		openStore: func(config.Database) (store.Store, error) {
			t.Error("-export-assets opened the database")
			return store.NewMemory(), nil
		},
		openBlobs: func(config.Files, *blob.Namer) (blob.Store, error) {
			t.Error("-export-assets opened the file store")
			return nil, os.ErrInvalid
		},
	}
	dir := filepath.Join(t.TempDir(), "assets-out")
	args := []string{"-config", filepath.Join(t.TempDir(), "missing.yaml"), "-export-assets", dir}
	if code := run(args, o); code != 0 {
		t.Fatalf("exit %d", code)
	}
	var m server.AssetManifest
	out2 := os.DirFS(dir)
	b, err := fs.ReadFile(out2, "manifest.json")
	if err != nil || json.Unmarshal(b, &m) != nil || m.Version != version || len(m.Files) != 2 || m.Build == "" {
		t.Fatalf("manifest %s: %v", b, err)
	}
	if got, _ := fs.ReadFile(out2, "assets/app-1.js"); !bytes.Equal(got, static["assets/app-1.js"].Data) {
		t.Fatal("asset bytes differ")
	}
	if !strings.Contains(out.String(), "exported 2 files to "+dir) || !strings.Contains(out.String(), "build "+m.Build) {
		t.Errorf("output %q", out.String())
	}
	// Idempotent; a conflicting file fails the run.
	if code := run(args, o); code != 0 {
		t.Fatalf("re-export: exit %d", code)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "app-1.css"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(args, o); code != 1 {
		t.Fatalf("conflict: exit %d, want 1", code)
	}
}
