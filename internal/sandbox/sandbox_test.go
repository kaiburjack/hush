package sandbox

import (
	"encoding/binary"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/net/bpf"

	"github.com/HBTGmbH/hush/internal/config"
)

func TestResultString(t *testing.T) {
	t.Parallel()

	for r, want := range map[Result]string{
		{}:                               "off",
		{LandlockABI: 6}:                 "landlock:v6",
		{Seccomp: true}:                  "seccomp",
		{LandlockABI: 4, Seccomp: true}:  "landlock:v4+seccomp",
		{LandlockABI: 11, Seccomp: true}: "landlock:v11+seccomp",
	} {
		if got := r.String(); got != want {
			t.Errorf("%+v: %q, want %q", r, got, want)
		}
	}
}

func TestFromConfig(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "db", "hush.db")
	cfg.Files.Dir = filepath.Join(dir, "files")
	cfg.Audit.Output = filepath.Join(dir, "audit", "audit.ndjson")
	cfg.Theme.AssetsDir = filepath.Join(dir, "branding")
	cfg.Metrics.Enabled = true
	cfg.Security.Seccomp = false
	for _, d := range []string{"db", "files", "audit", "branding"} {
		mkdir(t, filepath.Join(dir, d))
	}
	dir = realPath(t, dir) // macOS: /var -> /private/var
	p, err := FromConfig(cfg, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9090}, &net.TCPAddr{Port: 1337}, &net.TCPAddr{Port: 1337})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Landlock || p.Seccomp {
		t.Errorf("layers: landlock=%v seccomp=%v", p.Landlock, p.Seccomp)
	}
	wantRW := []string{filepath.Join(dir, "audit"), filepath.Join(dir, "db"), filepath.Join(dir, "files")}
	if !slices.Equal(p.RWDirs, wantRW) {
		t.Errorf("rw: %v, want %v", p.RWDirs, wantRW)
	}
	for _, want := range []string{filepath.Join(dir, "branding"), "/etc/ssl/certs", "/proc/self"} {
		if !slices.Contains(p.RODirs, want) {
			t.Errorf("ro dirs %v lack %s", p.RODirs, want)
		}
	}
	for _, want := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/resolv.conf",
		"/etc/hosts", "/etc/nsswitch.conf", "/etc/services", "/etc/protocols", "/proc/stat", "/dev/urandom"} {
		if !slices.Contains(p.ROFiles, want) {
			t.Errorf("ro files %v lack %s", p.ROFiles, want)
		}
	}
	if !slices.Equal(p.BindTCP, []uint16{1337, 9090}) {
		t.Errorf("bind: %v", p.BindTCP)
	}
	if len(p.Warnings) != 0 {
		t.Errorf("warnings: %q", p.Warnings)
	}
}

// Without SQLite, the disk store, a file audit log or metrics, nothing is
// writable and /proc stays hidden.
func TestFromConfigMinimal(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Database.Driver, cfg.Database.URL = "redis", "redis://localhost:6379/0"
	cfg.Files.Enabled = false
	cfg.Audit.Output = "stdout"
	p, err := FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.RWDirs)+len(p.BindTCP) != 0 {
		t.Errorf("unexpected grants: %+v", p)
	}
	for _, l := range [][]string{p.RODirs, p.ROFiles} {
		for _, path := range l {
			if filepath.Dir(path) == "/proc" || path == "/dev/urandom" {
				t.Errorf("unexpected read grant %s", path)
			}
		}
	}

	// An in-memory SQLite database has no directory.
	cfg.Database.Driver, cfg.Database.Path = "sqlite", ":memory:"
	if p, _ = FromConfig(cfg); len(p.RWDirs) != 0 {
		t.Errorf("rw for :memory:: %v", p.RWDirs)
	}
}

// Symlinked paths are granted where they lead: Landlock checks the real
// path. A symlinked database file: its target's directory (SQLite puts the
// -wal and -shm files there). The audit log: the directory the path names
// with its own symlinks resolved (rotation renames entries there).
func TestFromConfigSymlinks(t *testing.T) {
	t.Parallel()

	dir := realPath(t, t.TempDir())
	for _, d := range []string{"real-db", "real-files", "real-audit", "links", "audit-link-dir"} {
		mkdir(t, filepath.Join(dir, d))
	}
	writeFile(t, filepath.Join(dir, "real-db", "hush.db"))
	symlink(t, filepath.Join(dir, "real-db", "hush.db"), filepath.Join(dir, "links", "hush.db"))
	symlink(t, filepath.Join(dir, "real-files"), filepath.Join(dir, "links", "files"))
	symlink(t, filepath.Join(dir, "real-audit"), filepath.Join(dir, "links", "audit"))
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "links", "hush.db")
	cfg.Files.Dir = filepath.Join(dir, "links", "files")
	cfg.Audit.Output = filepath.Join(dir, "links", "audit", "audit.ndjson")
	p, err := FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(dir, "real-audit"), filepath.Join(dir, "real-db"), filepath.Join(dir, "real-files")}
	if !slices.Equal(p.RWDirs, want) {
		t.Errorf("rw: %v, want %v", p.RWDirs, want)
	}

	// The audit file itself a symlink: its own directory.
	writeFile(t, filepath.Join(dir, "real-audit", "audit.ndjson"))
	symlink(t, filepath.Join(dir, "real-audit", "audit.ndjson"), filepath.Join(dir, "audit-link-dir", "audit.ndjson"))
	cfg.Audit.Output = filepath.Join(dir, "audit-link-dir", "audit.ndjson")
	if p, _ = FromConfig(cfg); !slices.Contains(p.RWDirs, filepath.Join(dir, "audit-link-dir")) {
		t.Errorf("rw: %v lacks the audit link's directory", p.RWDirs)
	}
}

// An audit output that is a standard stream, a pipe, a socket or a device
// is opened before the sandbox and never rotated: no grant, and never its
// directory (/dev). A regular file: its directory.
func TestFromConfigAuditOutputs(t *testing.T) {
	t.Parallel()

	// Short: a unix socket path has ~100 bytes.
	dir, err := os.MkdirTemp("", "hs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	dir = realPath(t, dir)
	fifo := filepath.Join(dir, "fifo")
	if err = mkfifo(fifo); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "s")
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	writeFile(t, filepath.Join(dir, "regular.log"))

	cfg := config.Default()
	cfg.Database.Driver, cfg.Database.URL = "redis", "redis://localhost:6379/0"
	cfg.Files.Enabled = false
	for out, want := range map[string][]string{
		"stdout":                           nil,
		"stderr":                           nil,
		"/dev/stdout":                      nil,
		"/dev/stderr":                      nil,
		"/dev/fd/1":                        nil,
		"/proc/self/fd/2":                  nil,
		os.DevNull:                         nil,
		fifo:                               nil,
		sock:                               nil,
		filepath.Join(dir, "regular.log"):  {dir},
		filepath.Join(dir, "new.log"):      {dir}, // created at startup
		filepath.Join(dir, "sub", "a.log"): {filepath.Join(dir, "sub")},
	} {
		cfg.Audit.Output = out
		p, err := FromConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(p.RWDirs, want) {
			t.Errorf("audit.output %s: rw %v, want %v", out, p.RWDirs, want)
		}
	}
}

// A relative database path, or one directly under /, grants read-write on
// a directory that is not the database's own: warned.
func TestFromConfigDatabaseWarnings(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	for path, warn := range map[string]bool{"hush.db": true, "/hush.db": true, "/data/hush.db": false, ":memory:": false} {
		cfg.Database.Path = path
		p, _ := FromConfig(cfg)
		if got := len(p.Warnings) > 0; got != warn {
			t.Errorf("database.path %s: warnings %q, want some: %v", path, p.Warnings, warn)
		}
	}
	cfg.Security.Landlock = false
	cfg.Database.Path = "/hush.db"
	if p, _ := FromConfig(cfg); len(p.Warnings) == 0 {
		t.Error("the warning is about the configuration, whether Landlock is on or not")
	}
}

// A resolver file symlinked into another directory (systemd-resolved,
// NetworkManager) also grants that directory: they replace the file by
// rename. Never a top-level directory.
func TestResolverRules(t *testing.T) {
	t.Parallel()

	dir := realPath(t, t.TempDir())
	etc, resolve := filepath.Join(dir, "etc"), filepath.Join(dir, "run", "resolve")
	mkdir(t, etc)
	mkdir(t, resolve)
	writeFile(t, filepath.Join(resolve, "stub-resolv.conf"))
	writeFile(t, filepath.Join(etc, "hosts"))
	writeFile(t, filepath.Join(etc, "real-services"))
	symlink(t, filepath.Join(resolve, "stub-resolv.conf"), filepath.Join(etc, "resolv.conf"))
	symlink(t, filepath.Join(etc, "real-services"), filepath.Join(etc, "services")) // same directory
	symlink(t, "/", filepath.Join(etc, "root-link"))
	in := []string{filepath.Join(etc, "resolv.conf"), filepath.Join(etc, "hosts"), filepath.Join(etc, "services"),
		filepath.Join(etc, "missing"), filepath.Join(etc, "root-link")}
	files, dirs := resolverRules(in)
	if !slices.Equal(files, in) {
		t.Errorf("files: %v", files)
	}
	if !slices.Equal(dirs, []string{resolve}) {
		t.Errorf("dirs: %v, want [%s]", dirs, resolve)
	}
}

func mkdir(t *testing.T, d string) {
	t.Helper()
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func realPath(t *testing.T, path string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Apply with both layers off does nothing (and logs the two warnings).
func TestApplyOff(t *testing.T) {
	t.Parallel()

	r, err := Apply(Policy{}, slog.New(slog.DiscardHandler))
	if err != nil || r != (Result{}) {
		t.Fatalf("%+v %v", r, err)
	}
}

// The seccomp program, run in x/net/bpf's VM for both release
// architectures. The VM loads words big-endian (the kernel: native order),
// so the test encodes seccomp_data's 32-bit words big-endian.
func TestSandboxFilter(t *testing.T) {
	t.Parallel()

	const (
		archX86_64  = 0xc000003e // AUDIT_ARCH_X86_64
		archAArch64 = 0xc00000b7 // AUDIT_ARCH_AARCH64
		archI386    = 0x40000003 // AUDIT_ARCH_I386
		archARM     = 0x40000028 // AUDIT_ARCH_ARM
		deny        = seccompRetErrno | errnoEPERM
		allow       = seccompRetAllow
		tcp, udp    = 6, 17 // IPPROTO_TCP, IPPROTO_UDP
	)
	type call struct {
		arch, nr, proto uint32 // proto: args[2]
		want            int
	}
	amd64 := syscalls{auditArch: archX86_64, execve: 59, execveat: 322, listen: 50, socket: 41, socketpair: 53, ioUringSetup: 425, denyX32: true}
	arm64 := syscalls{auditArch: archAArch64, execve: 221, execveat: 281, listen: 201, socket: 198, socketpair: 199, ioUringSetup: 425}
	for _, tc := range []struct {
		name  string
		s     syscalls
		calls []call
	}{
		{"amd64", amd64, []call{
			{archX86_64, 59, 0, deny},                   // execve
			{archX86_64, 322, 0, deny},                  // execveat
			{archX86_64, 50, 0, deny},                   // listen
			{archX86_64, 49, 0, allow},                  // bind
			{archX86_64, 43, 0, allow},                  // accept
			{archX86_64, 288, 0, allow},                 // accept4
			{archX86_64, 42, 0, allow},                  // connect
			{archX86_64, 0, ipprotoMPTCP, allow},        // read (args[2] is only checked for sockets)
			{archX86_64, 57, 0, allow},                  // fork
			{archX86_64, 317, 0, allow},                 // seccomp
			{archX86_64, 41, ipprotoMPTCP, deny},        // socket(AF_INET*, SOCK_STREAM, IPPROTO_MPTCP)
			{archX86_64, 53, ipprotoMPTCP, deny},        // socketpair(..., IPPROTO_MPTCP)
			{archX86_64, 41, tcp, allow},                // socket(..., IPPROTO_TCP)
			{archX86_64, 41, 0, allow},                  // socket(..., 0): TCP, UDP or unix
			{archX86_64, 41, udp, allow},                // socket(..., IPPROTO_UDP)
			{archX86_64, 53, 0, allow},                  // socketpair(AF_UNIX, ...)
			{archX86_64, 425, 0, deny},                  // io_uring_setup
			{archX86_64, x32SyscallBit | 59, 0, deny},   // x32 execve
			{archX86_64, x32SyscallBit | 520, 0, deny},  // x32 execve (compat number)
			{archX86_64, x32SyscallBit | 41, tcp, deny}, // x32 socket: the whole ABI
			{archX86_64, x32SyscallBit, 0, deny},        // x32 read (0)
			{archI386, 11, 0, deny},                     // i386 execve via int 0x80
			{archI386, 102, 0, deny},                    // i386 socketcall: the whole ABI
			{archAArch64, 59, 0, deny},                  // any foreign arch
		}},
		{"arm64", arm64, []call{
			{archAArch64, 221, 0, deny},            // execve
			{archAArch64, 281, 0, deny},            // execveat
			{archAArch64, 201, 0, deny},            // listen
			{archAArch64, 200, 0, allow},           // bind
			{archAArch64, 202, 0, allow},           // accept
			{archAArch64, 242, 0, allow},           // accept4
			{archAArch64, 203, 0, allow},           // connect
			{archAArch64, 50, 0, allow},            // fchdir (amd64's listen number)
			{archAArch64, 63, 0, allow},            // read
			{archAArch64, 59, 0, allow},            // pipe2 (amd64's execve number)
			{archAArch64, 41, ipprotoMPTCP, allow}, // amd64's socket number: something else here
			{archAArch64, 220, 0, allow},           // clone
			{archAArch64, 198, ipprotoMPTCP, deny}, // socket(..., IPPROTO_MPTCP)
			{archAArch64, 199, ipprotoMPTCP, deny}, // socketpair(..., IPPROTO_MPTCP)
			{archAArch64, 198, tcp, allow},         // socket(..., IPPROTO_TCP)
			{archAArch64, 198, 0, allow},           // socket(..., 0)
			{archAArch64, 199, 0, allow},           // socketpair(AF_UNIX, ...)
			{archAArch64, 425, 0, deny},            // io_uring_setup
			{archARM, 11, 0, deny},                 // AArch32 compat execve
			{archARM, 281, ipprotoMPTCP, deny},     // AArch32 compat socket: the whole ABI
		}},
	} {
		prog := sandboxFilter(tc.s)
		if _, err := bpf.Assemble(prog); err != nil {
			t.Fatalf("%s: assemble: %v", tc.name, err)
		}
		vm, err := bpf.NewVM(prog)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for _, c := range tc.calls {
			data := make([]byte, 64) // struct seccomp_data: nr, arch, ip, args[6]
			binary.BigEndian.PutUint32(data[offNr:], c.nr)
			binary.BigEndian.PutUint32(data[offArch:], c.arch)
			binary.BigEndian.PutUint32(data[offArg2Low:], c.proto)
			got, err := vm.Run(data)
			if err != nil || got != c.want {
				t.Errorf("%s: arch %#x nr %#x proto %d: %#x %v, want %#x", tc.name, c.arch, c.nr, c.proto, got, err, c.want)
			}
		}
	}
}
