//go:build linux

package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The sandbox cannot be undone, so each test applies it in a child: the
// test binary re-executed with childEnv set to the JSON of a childSpec.
// The child prints one JSON probeResult per line.
const childEnv = "HUSH_SANDBOX_TEST_CHILD"

type childSpec struct {
	Policy  Policy `json:"policy"`
	RW      string `json:"rw"`      // inside Policy.RWDirs
	Outside string `json:"outside"` // a directory no rule covers, holding "secret"
	RO      string `json:"ro"`      // in Policy.ROFiles
	Allowed uint16 `json:"allowed"` // in Policy.BindTCP
	Denied  uint16 `json:"denied"`  // not in Policy.BindTCP
	// DropCaches: evict the dentry and inode caches (root, writable
	// /proc/sys) after the sandbox, then read /proc again.
	DropCaches bool `json:"drop_caches"`
}

type probeResult struct {
	Probe string `json:"probe"`
	Errno string `json:"errno"` // "" on success, else e.g. "EACCES" (or the error text)
}

func TestMain(m *testing.M) {
	if spec := os.Getenv(childEnv); spec != "" {
		os.Exit(child(spec))
	}
	os.Exit(m.Run())
}

// child applies the sandbox and runs the probes.
func child(raw string) int {
	var s childSpec
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	out := json.NewEncoder(os.Stdout)
	report := func(probe string, err error) {
		if eerr := out.Encode(probeResult{probe, errnoName(err)}); eerr != nil {
			fmt.Fprintln(os.Stderr, eerr)
		}
	}

	// A thread that exists before the sandbox (and stays locked to its
	// goroutine) must be restricted too.
	type job struct {
		fn   func() error
		done chan error
	}
	jobs := make(chan job)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine
		for j := range jobs {
			j.done <- j.fn()
		}
	}()
	onOldThread := func(fn func() error) error {
		j := job{fn, make(chan error)}
		jobs <- j
		return <-j.done
	}
	_ = onOldThread(func() error { return nil })

	// An in-memory copy of this (static, unless built with cgo) binary:
	// files on the kernel's internal memfd mount are outside Landlock's
	// reach, so only seccomp stops executing them.
	self, _ := os.Executable()
	memfd, err := copyToMemfd(self)
	if err != nil {
		fmt.Fprintln(os.Stderr, "memfd:", err)
		return 2
	}

	// Opened before the sandbox: writing an open descriptor needs no rule.
	var dropCaches *os.File
	if s.DropCaches {
		if dropCaches, err = os.OpenFile("/proc/sys/vm/drop_caches", os.O_WRONLY, 0); err != nil {
			fmt.Fprintln(os.Stderr, "drop_caches:", err)
			return 2
		}
	}

	if _, aerr := Apply(s.Policy, slog.New(slog.NewTextHandler(os.Stderr, nil))); aerr != nil {
		fmt.Fprintln(os.Stderr, "apply:", aerr)
		return 3
	}

	write := func(path string) error { return os.WriteFile(path, []byte("x"), 0o600) }
	report("write_rw", write(filepath.Join(s.RW, "new")))
	report("rename_rw", os.Rename(filepath.Join(s.RW, "new"), filepath.Join(s.RW, "new2")))
	report("remove_rw", os.Remove(filepath.Join(s.RW, "new2")))
	report("write_outside", write(filepath.Join(s.Outside, "new")))
	report("read_outside", readFile(filepath.Join(s.Outside, "secret")))
	_, err = os.ReadDir(s.RW) // the orphan sweep lists files.dir
	report("list_rw", err)
	_, err = os.ReadDir(s.Outside)
	report("list_outside", err)
	report("read_ro", readFile(s.RO))
	f, err := os.OpenFile(s.RO, os.O_WRONLY, 0)
	if err == nil {
		_ = f.Close()
	}
	report("write_ro", err)
	report("thread_write_outside", onOldThread(func() error { return write(filepath.Join(s.Outside, "thread")) }))
	report("signal_parent", unix.Kill(os.Getppid(), 0)) // the test process: outside the sandbox
	report("socket_mptcp", newSocket(unix.IPPROTO_MPTCP))
	report("socket_tcp", newSocket(unix.IPPROTO_TCP))
	report("socket_default", newSocket(0))
	report("io_uring", ioUringSetup())
	report("bind_allowed", bindTCP(s.Allowed))
	report("bind_denied", bindTCP(s.Denied))
	report("bind_denied_mptcp", bindMPTCP(s.Denied))
	report("listen_unbound", listenUnbound())
	report("read_proc_self", readFile("/proc/self/stat"))
	if dropCaches != nil {
		// 2: dentries and inodes. procfs makes new inodes on the next
		// lookup; the pinned rule paths must keep theirs.
		_, err = dropCaches.WriteString("2")
		report("drop_caches", err)
		report("read_proc_self_after_drop", readFile("/proc/self/stat"))
		_, err = os.ReadDir("/proc/self/fd")
		report("list_proc_self_fd_after_drop", err)
		report("read_proc_stat_after_drop", readFile("/proc/stat"))
	}
	report("exec_true", spawn("/bin/true", nil))
	report("exec_self", spawn(self, nil))
	report("memfd_exec", spawn("/proc/self/fd/3", memfd)) // the child's fd 3
	report("thread_exec", onOldThread(func() error { return spawn("/bin/true", nil) }))

	// Raw execve / execveat in this very process, last: if one succeeded,
	// /bin/true would replace the child and its result would be missing.
	argv := []string{"/bin/true"}
	report("raw_execve", syscall.Exec("/bin/true", argv, nil))
	path, _ := unix.BytePtrFromString("/bin/true")
	arg0, _ := unix.BytePtrFromString("true")
	args := []*byte{arg0, nil}
	env := []*byte{nil}
	cwd := unix.AT_FDCWD
	_, _, errno := unix.Syscall6(unix.SYS_EXECVEAT, uintptr(cwd),
		uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&args[0])), uintptr(unsafe.Pointer(&env[0])), 0, 0) //nolint:gosec // G103: pointers valid for the call
	var rerr error
	if errno != 0 {
		rerr = errno
	}
	report("raw_execveat", rerr)
	return 0
}

// spawn forks and executes path (/bin/true or the test binary, which then
// runs no tests) with extra as fd 3, and waits. os.StartProcess, unlike
// os/exec, goes straight to execve: os/exec's LookPath would first test
// the file with faccessat2 in this process.
func spawn(path string, extra *os.File) error {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, childEnv+"=") {
			env = append(env, kv)
		}
	}
	files := []*os.File{os.Stdin, os.Stderr, os.Stderr}
	if extra != nil {
		files = append(files, extra)
	}
	p, err := os.StartProcess(path, []string{path, "-test.run=^$"}, &os.ProcAttr{Env: env, Files: files})
	if err != nil {
		return err
	}
	st, err := p.Wait()
	if err == nil && !st.Success() {
		err = errors.New(st.String())
	}
	return err
}

func copyToMemfd(path string) (*os.File, error) {
	fd, err := unix.MemfdCreate("hush-sandbox-test", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	m := os.NewFile(uintptr(fd), "memfd")
	src, err := os.Open(path) //nolint:gosec // G304: the test binary
	if err != nil {
		return nil, err
	}
	defer func() { _ = src.Close() }()
	_, err = io.Copy(m, src)
	return m, err
}

// staticBinary reports whether the test binary has no ELF interpreter
// (with cgo, e.g. -race, the dynamic loader is a file Landlock denies).
func staticBinary(t *testing.T) bool {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := elf.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return false
		}
	}
	return true
}

// bindMPTCP binds a Multipath TCP socket to 127.0.0.1:port.
func bindMPTCP(port uint16) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_MPTCP)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.Bind(fd, &unix.SockaddrInet4{Port: int(port), Addr: [4]byte{127, 0, 0, 1}})
}

// listenUnbound listens on a socket that was never bound: the kernel binds
// it to a random port without a bind call, so Landlock never sees it.
func listenUnbound() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.Listen(fd, 1)
}

// newSocket creates (and closes) an AF_INET stream socket with proto.
func newSocket(proto int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, proto)
	if err == nil {
		_ = unix.Close(fd)
	}
	return err
}

// ioUringSetup creates (and closes) a one-entry io_uring.
func ioUringSetup() error {
	var params [120]byte                                                                             // struct io_uring_params, zeroed
	fd, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params[0])), 0) //nolint:gosec // G103: valid for the call
	if errno != 0 {
		return errno
	}
	_ = unix.Close(int(fd))
	return nil
}

func readFile(path string) error {
	_, err := os.ReadFile(path) //nolint:gosec // G304: test paths
	return err
}

// bindTCP binds a classic TCP socket to 127.0.0.1:port (no listen: the
// seccomp filter refuses that whatever the port).
func bindTCP(port uint16) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.Bind(fd, &unix.SockaddrInet4{Port: int(port), Addr: [4]byte{127, 0, 0, 1}})
}

func errnoName(err error) string {
	if err == nil {
		return ""
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if n := unix.ErrnoName(errno); n != "" {
			return n
		}
	}
	return err.Error()
}

// runChild runs the sandboxed child and returns its probe results.
func runChild(t *testing.T, s childSpec) map[string]string {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "-test.run=^$") //nolint:gosec // G204: the test binary itself
	cmd.Env = append(os.Environ(), childEnv+"="+string(raw))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		t.Fatalf("child: %v\nstderr:\n%s", err, stderr.String())
	}
	t.Logf("child stderr:\n%s", stderr.String())
	got := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	for sc.Scan() {
		var r probeResult
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("child output %q: %v", sc.Text(), err)
		}
		got[r.Probe] = r.Errno
	}
	return got
}

// newSpec prepares the directories and two free ports.
func newSpec(t *testing.T, p Policy) childSpec {
	t.Helper()
	base := t.TempDir()
	s := childSpec{RW: filepath.Join(base, "rw"), Outside: filepath.Join(base, "outside"), RO: filepath.Join(base, "ro", "file")}
	for _, d := range []string{s.RW, s.Outside, filepath.Dir(s.RO)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(s.Outside, "secret"), s.RO} {
		if err := os.WriteFile(f, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.Allowed, s.Denied = freePort(t), freePort(t)
	p.RWDirs, p.ROFiles, p.BindTCP = []string{s.RW}, []string{s.RO}, []uint16{s.Allowed}
	s.Policy = p
	return s
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ta, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("not TCP: %v", ln.Addr())
	}
	return uint16(ta.Port) //nolint:gosec // G115: a TCP port
}

// landlockABI is the ABI the sandbox will enforce (skips without Landlock).
func landlockABI(t *testing.T) int {
	t.Helper()
	kernel, abi, err := effectiveABI()
	if abi < 1 {
		t.Skipf("Landlock not available on this kernel (%v)", err)
	}
	t.Logf("Landlock ABI: kernel %d, enforced %d", kernel, abi)
	return abi
}

func expect(t *testing.T, got map[string]string, want map[string][]string) {
	t.Helper()
	for probe, ok := range want {
		e, ran := got[probe]
		if !ran {
			t.Errorf("%s: did not run (the child ended early: exec succeeded?)", probe)
			continue
		}
		matched := false
		for _, w := range ok {
			matched = matched || e == w
		}
		if !matched {
			t.Errorf("%s: %q, want one of %q", probe, e, ok)
		}
	}
}

var (
	allowed = []string{""}
	eacces  = []string{"EACCES"}
	eperm   = []string{"EPERM"}
)

func TestSeccompOnly(t *testing.T) {
	t.Parallel()

	got := runChild(t, newSpec(t, Policy{Seccomp: true}))
	expect(t, got, map[string][]string{
		"socket_mptcp":   eperm,
		"socket_tcp":     allowed,
		"socket_default": allowed,
		"io_uring":       eperm,
		"listen_unbound": eperm,
		"bind_allowed":   allowed, // binding is not listening
		"memfd_exec":     eperm,
		"write_outside":  allowed, // no Landlock
		"read_outside":   allowed,
		"bind_denied":    allowed,
		"exec_true":      eperm,
		"exec_self":      eperm,
		"thread_exec":    eperm,
		"raw_execve":     eperm,
		"raw_execveat":   eperm,
	})
}

func TestLandlockOnly(t *testing.T) {
	t.Parallel()

	abi := landlockABI(t)
	got := runChild(t, newSpec(t, Policy{Landlock: true}))
	want := map[string][]string{
		"write_rw":             allowed,
		"rename_rw":            allowed,
		"remove_rw":            allowed,
		"list_rw":              allowed,
		"write_outside":        eacces,
		"read_outside":         eacces,
		"list_outside":         eacces,
		"read_ro":              allowed,
		"write_ro":             eacces,
		"thread_write_outside": eacces,
		"bind_allowed":         allowed,
		"read_proc_self":       eacces, // no rule
		// Why seccomp denies listen: an unbound socket's listen binds
		// without bind, so Landlock never checks it.
		"listen_unbound": allowed,
		"exec_true":      eacces, // no execute right anywhere
		"exec_self":      eacces,
		"thread_exec":    eacces,
		"raw_execve":     eacces,
		"raw_execveat":   eacces,
	}
	if staticBinary(t) {
		// Why seccomp is needed on top of Landlock: an in-memory file
		// still executes.
		want["memfd_exec"] = allowed
	} else {
		want["memfd_exec"] = eacces // the dynamic loader is a denied file
	}
	if abi >= 4 {
		want["bind_denied"] = eacces
	} else {
		t.Logf("Landlock ABI %d < 4: TCP bind is not restricted; bind_denied not checked", abi)
	}
	// Why seccomp blocks MPTCP: Landlock's TCP rules do not cover it.
	t.Logf("without seccomp: MPTCP socket %q, MPTCP bind on a denied port %q", got["socket_mptcp"], got["bind_denied_mptcp"])
	if abi >= 6 {
		want["signal_parent"] = eperm
	} else {
		want["signal_parent"] = allowed
		t.Logf("Landlock ABI %d < 6: signals are not scoped; signal_parent may succeed", abi)
	}
	expect(t, got, want)
}

func TestLandlockAndSeccomp(t *testing.T) {
	t.Parallel()

	landlockABI(t)
	got := runChild(t, newSpec(t, Policy{Landlock: true, Seccomp: true}))
	expect(t, got, map[string][]string{
		"write_rw":          allowed,
		"write_outside":     eacces,
		"read_outside":      eacces,
		"read_ro":           allowed,
		"bind_allowed":      allowed,
		"socket_mptcp":      eperm,
		"bind_denied_mptcp": eperm,
		"socket_tcp":        allowed,
		"io_uring":          eperm,
		"listen_unbound":    eperm,
		"exec_true":         eperm, // seccomp acts at syscall entry, before Landlock
		"exec_self":         eperm,
		"memfd_exec":        eperm,
		"thread_exec":       eperm,
		"raw_execve":        eperm,
		"raw_execveat":      eperm,
	})
}

// The /proc rules (metrics.enabled) survive the kernel evicting procfs's
// dentries and inodes: Apply pins the rule paths. Needs root and a writable
// /proc/sys (a privileged container).
func TestProcRulesSurviveDropCaches(t *testing.T) {
	t.Parallel()

	landlockABI(t)
	f, err := os.OpenFile("/proc/sys/vm/drop_caches", os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("cannot drop caches here: %v", err)
	}
	_ = f.Close()
	s := newSpec(t, Policy{Landlock: true})
	s.Policy.RODirs = append(s.Policy.RODirs, "/proc/self")
	s.Policy.ROFiles = append(s.Policy.ROFiles, "/proc/stat")
	s.DropCaches = true
	expect(t, runChild(t, s), map[string][]string{
		"read_proc_self":               allowed,
		"drop_caches":                  allowed,
		"read_proc_self_after_drop":    allowed,
		"list_proc_self_fd_after_drop": allowed,
		"read_proc_stat_after_drop":    allowed,
		"read_outside":                 eacces,
	})
}

// Availability is probed before installing, so only a kernel or runtime
// without seccomp is "unavailable"; once the probe passed, every install
// failure (a broken filter: EINVAL) is fatal.
func TestApplySeccompErrors(t *testing.T) {
	t.Parallel()

	if _, ok := auditArchs[runtime.GOARCH]; !ok {
		t.Skipf("no filter for %s", runtime.GOARCH)
	}
	log := slog.New(slog.DiscardHandler)
	var installed int
	fake := func(probe error, tid uintptr, install error) seccompKernel {
		return seccompKernel{
			available: func() error { return probe },
			install: func(p *unix.SockFprog) (uintptr, error) {
				if p.Len == 0 || p.Filter == nil {
					t.Error("empty program")
				}
				installed++
				return tid, install
			},
		}
	}
	for _, probe := range []error{unix.ENOSYS, unix.EINVAL, unix.EPERM} {
		if ok, err := applySeccomp(log, fake(probe, 0, nil)); ok || err != nil {
			t.Errorf("probe %v: %v %v, want unavailable", probe, ok, err)
		}
	}
	if installed != 0 {
		t.Errorf("installed after a failed probe")
	}
	for _, e := range []error{unix.EINVAL, unix.EPERM, unix.EACCES, unix.EFAULT} {
		if ok, err := applySeccomp(log, fake(nil, 0, e)); ok || !errors.Is(err, e) {
			t.Errorf("install %v: %v %v, want the error", e, ok, err)
		}
	}
	if ok, err := applySeccomp(log, fake(nil, 1234, nil)); ok || err == nil {
		t.Errorf("TSYNC failure: %v %v", ok, err)
	}
	if ok, err := applySeccomp(log, fake(nil, 0, nil)); !ok || err != nil {
		t.Errorf("success: %v %v", ok, err)
	}
	// The real probe on this kernel (no filter is installed).
	t.Logf("seccomp available here: %v", kernelSeccomp.available())
}
