package main

import (
	"fmt"
	"os"
	"testing"
)

// pkgDir is the package directory; tests run from a temporary directory
// (see TestMain), so package files are read relative to it.
var pkgDir string

// TestMain runs every test from an empty, writable temporary directory.
// Opening a secret may save a file into the working directory (and checks that
// it is writable first), so tests must not depend on the package directory
// being writable: it may be a read-only source mount.
func TestMain(m *testing.M) {
	os.Exit(runFromTempDir(m))
}

func runFromTempDir(m *testing.M) int {
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "getwd:", err)
		return 1
	}
	pkgDir = wd
	tmp, err := os.MkdirTemp("", "hush-cli-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "temp dir:", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if err := os.Chdir(tmp); err != nil {
		fmt.Fprintln(os.Stderr, "chdir:", err)
		return 1
	}
	defer func() { _ = os.Chdir(wd) }()
	return m.Run()
}
