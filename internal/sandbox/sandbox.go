// Package sandbox is the sandbox Hush applies to itself once it has started
// (config loaded, every listener bound, before serving), on Linux:
//
//   - Landlock (best effort): file access only to the paths the effective
//     configuration needs, never execute; on kernels with Landlock ABI >= 4
//     TCP bind only to the configured listen ports; with ABI >= 6 no
//     abstract unix socket connections or signals outside the sandbox.
//   - seccomp: execve, execveat, listen, MPTCP sockets and io_uring fail
//     with EPERM.
//
// Neither can be undone, so only cmd/hush's main path applies them, never a
// test process (server.New does not). docs/DESIGN.md "Process sandbox" has
// the rule list; keep it, and Policy, in step when Hush opens a new file
// after startup.
package sandbox

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/HBTGmbH/hush/internal/audit"
	"github.com/HBTGmbH/hush/internal/config"
)

// Policy is what the sandbox allows. Paths are absolute. Read-only paths
// that do not exist are skipped; read-write ones must exist.
type Policy struct {
	Landlock bool `json:"landlock"` // apply Landlock
	Seccomp  bool `json:"seccomp"`  // apply the seccomp filter

	// RWDirs: read, write, create, truncate and delete files beneath
	// (renames only within one directory).
	RWDirs []string `json:"rw_dirs"`
	// RODirs: read files and list directories beneath.
	RODirs []string `json:"ro_dirs"`
	// ROFiles: read these files.
	ROFiles []string `json:"ro_files"`
	// BindTCP: the TCP ports that may be bound (the listeners'). Landlock
	// ABI >= 4.
	BindTCP []uint16 `json:"bind_tcp"`

	// Warnings about the configuration found while deriving the policy;
	// Apply logs them.
	Warnings []string `json:"-"`
}

// Result says which layers are in force.
type Result struct {
	// LandlockABI is the Landlock ABI version enforced (the kernel's, or 5
	// when the kernel lacks the signal-scoping fix), else 0.
	LandlockABI int
	Seccomp     bool
}

// String is the startup line's sandbox value: "landlock:v6+seccomp",
// "landlock:v6", "seccomp" or "off".
func (r Result) String() string {
	var parts []string
	if r.LandlockABI > 0 {
		parts = append(parts, fmt.Sprintf("landlock:v%d", r.LandlockABI))
	}
	if r.Seccomp {
		parts = append(parts, "seccomp")
	}
	if len(parts) == 0 {
		return "off"
	}
	return strings.Join(parts, "+")
}

// Apply enforces p on the whole process (every thread, and any started
// later): Landlock first, then seccomp. A layer the kernel lacks is logged
// as a warning and skipped; any other failure is returned (the caller
// should not serve). It is a no-op, logged at Debug, outside Linux.
func Apply(p Policy, log *slog.Logger) (Result, error) {
	if !p.Landlock {
		log.Warn("security.landlock is off: a hardening layer is disabled (file system, bind and IPC restrictions)")
	}
	if !p.Seccomp {
		log.Warn("security.seccomp is off: a hardening layer is disabled (the process may execute programs)")
	}
	if !p.Landlock && !p.Seccomp {
		return Result{}, nil
	}
	for _, w := range p.Warnings {
		log.Warn("sandbox: " + w)
	}
	return apply(p, log)
}

// Paths Go's crypto/x509 reads the system roots from on Linux
// (crypto/x509/root_linux.go), unless SSL_CERT_FILE / SSL_CERT_DIR are set.
var (
	caFiles = []string{
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/ssl/ca-bundle.pem",
		"/etc/pki/tls/cacert.pem",
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
		"/etc/ssl/cert.pem",
	}
	caDirs = []string{"/etc/ssl/certs", "/etc/pki/tls/certs"}
)

// resolverFiles are what Go's pure-Go resolver reads, at the first lookup
// and again when they change (net/dnsclient_unix.go, hosts.go, nss.go,
// port_unix.go, lookup_unix.go).
var resolverFiles = []string{"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/services", "/etc/protocols"}

// resolverRules grants read on each of files and, when one is a symlink
// into another directory (/etc/resolv.conf -> /run/systemd/resolve/...,
// /run/NetworkManager/...), on that directory too: resolved and
// NetworkManager replace the file by rename, and a Landlock rule belongs to
// the replaced file. Not when the target's directory is "/" or a top-level
// one (/run would include /run/secrets). A rename-replace of the file in
// its own directory (/etc itself) is not covered: that needs a restart.
func resolverRules(files []string) (roFiles, roDirs []string) {
	for _, f := range files {
		roFiles = append(roFiles, f)
		target, err := filepath.EvalSymlinks(f)
		if err != nil {
			continue
		}
		if d := filepath.Dir(target); d != filepath.Dir(f) && strings.Count(d, "/") >= 2 {
			roDirs = append(roDirs, d)
		}
	}
	return roFiles, roDirs
}

// FromConfig derives the policy from the effective configuration and the
// bound listeners' addresses. Paths are resolved (symlinks followed) as they
// are now, after startup created the database, file store and audit log.
func FromConfig(cfg config.Config, listeners ...net.Addr) (Policy, error) {
	p := Policy{Landlock: cfg.Security.Landlock, Seccomp: cfg.Security.Seccomp}
	var errs []error
	abs := func(path string) string {
		a, err := filepath.Abs(path)
		if err != nil {
			errs = append(errs, err)
		}
		return a
	}
	// resolve is abs with every symlink followed: Landlock checks the real
	// path, so a rule on a link's directory would not cover its target. A
	// missing file: its directory resolved.
	resolve := func(path string) string {
		a := abs(path)
		if r, err := filepath.EvalSymlinks(a); err == nil {
			return r
		}
		if r, err := filepath.EvalSymlinks(filepath.Dir(a)); err == nil {
			return filepath.Join(r, filepath.Base(a))
		}
		return a
	}

	// Read-write: the SQLite database's directory (its -wal, -shm and
	// -journal files live next to it; SQLite follows a symlinked database
	// path to the real file first), the disk file store, and the audit
	// log's directory (rotation creates and renames files there).
	if cfg.Database.Driver == "sqlite" && cfg.Database.Path != ":memory:" {
		dir := filepath.Dir(resolve(cfg.Database.Path))
		p.RWDirs = append(p.RWDirs, dir)
		if !filepath.IsAbs(cfg.Database.Path) || dir == "/" {
			p.Warnings = append(p.Warnings, fmt.Sprintf("database.path %q is relative or directly under /, so Landlock grants "+
				"read-write on all of %s; put the database in a directory of its own", cfg.Database.Path, dir))
		}
	}
	if cfg.Files.Enabled && cfg.Files.Driver == "disk" {
		p.RWDirs = append(p.RWDirs, resolve(cfg.Files.Dir))
	}
	if out := cfg.Audit.Output; cfg.Audit.Enabled && audit.Stream(out) == nil {
		// Rotation renames and creates entries in the directory the path
		// names, so resolve the directory, not the file (which may be a
		// symlink: rotation then replaces the link). A pipe, socket or
		// device is opened before the sandbox and never rotated: no rule.
		st, err := os.Stat(out)
		dir := resolve(filepath.Dir(abs(out)))
		// /dev itself or /proc (/dev/fd/N, /proc/self/fd/N): a descriptor's
		// target, never rotatable.
		special := dir == "/dev" || dir == "/proc" || strings.HasPrefix(dir, "/proc/")
		if (err != nil || st.Mode().IsRegular()) && !special {
			p.RWDirs = append(p.RWDirs, dir)
		}
	}

	// Read-only. The config file, secret files (*_file) and the TLS
	// certificate and key are read before the sandbox only, so they get no
	// rule.
	if cfg.Theme.AssetsDir != "" {
		p.RODirs = append(p.RODirs, resolve(cfg.Theme.AssetsDir)) // /branding/, read per request
	}
	// CA certificates (outbound TLS: OIDC, SMTP, S3, webhooks, Redis). Apply
	// also loads them before enforcing (see warmUp), so this matters only
	// if Go ever re-reads them.
	p.ROFiles = append(p.ROFiles, caFiles...)
	p.RODirs = append(p.RODirs, caDirs...)
	if f := os.Getenv("SSL_CERT_FILE"); f != "" {
		p.ROFiles = append(p.ROFiles, abs(f))
	}
	for d := range strings.SplitSeq(os.Getenv("SSL_CERT_DIR"), ":") {
		if d != "" {
			p.RODirs = append(p.RODirs, abs(d))
		}
	}
	files, dirs := resolverRules(resolverFiles)
	p.ROFiles, p.RODirs = append(p.ROFiles, files...), append(p.RODirs, dirs...)
	if cfg.Metrics.Enabled {
		// The Prometheus process collector reads /proc/<pid>/{stat,limits,
		// fd/,net/netstat} and /proc/stat (boot time) on every scrape.
		p.RODirs = append(p.RODirs, "/proc/self")
		p.ROFiles = append(p.ROFiles, "/proc/stat")
	}
	if cfg.Database.Driver == "sqlite" {
		// SQLite seeds its PRNG from /dev/urandom once (normally while the
		// database is opened, before the sandbox).
		p.ROFiles = append(p.ROFiles, "/dev/urandom")
	}

	for _, a := range listeners {
		if ta, ok := a.(*net.TCPAddr); ok && ta.Port > 0 && ta.Port <= 65535 {
			p.BindTCP = append(p.BindTCP, uint16(ta.Port))
		}
	}

	for _, l := range []*[]string{&p.RWDirs, &p.RODirs, &p.ROFiles} {
		slices.Sort(*l)
		*l = slices.Compact(*l)
	}
	slices.Sort(p.BindTCP)
	p.BindTCP = slices.Compact(p.BindTCP)
	return p, errors.Join(errs...)
}
