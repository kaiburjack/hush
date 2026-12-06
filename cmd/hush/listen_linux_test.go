//go:build linux

package main

import (
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The main and metrics listeners are plain TCP, not Multipath TCP (Go's
// default for net.Listen): Landlock's bind rule covers only classic TCP,
// and the sandbox's seccomp filter refuses MPTCP sockets.
func TestListenersArePlainTCP(t *testing.T) {
	t.Parallel()

	cfg := testConfig(t, 5*time.Second, 0, 0)
	cfg.Metrics.Enabled = true
	cfg.Metrics.Addr = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	r := startRun(t, cfg, testOpts())
	for _, addr := range []string{r.addr, cfg.Metrics.Addr} {
		_, p, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		port, _ := strconv.Atoi(p)
		proto, ok := listenerProtocol(t, port)
		if !ok {
			t.Fatalf("no listening socket on port %d", port)
		}
		if proto != unix.IPPROTO_TCP {
			t.Errorf("listener on %s: SO_PROTOCOL %d, want IPPROTO_TCP (%d)", addr, proto, unix.IPPROTO_TCP)
		}
	}
	r.signal()
	if code := r.wait(t, 10*time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ta, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("not TCP: %v", ln.Addr())
	}
	return ta.Port
}

// listenerProtocol finds this process's listening socket on 127.0.0.1:port
// among its descriptors and returns its SO_PROTOCOL.
func listenerProtocol(t *testing.T, port int) (int, bool) {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range fds {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if l, lerr := os.Readlink("/proc/self/fd/" + e.Name()); lerr != nil || len(l) < 7 || l[:7] != "socket:" {
			continue
		}
		if acc, aerr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN); aerr != nil || acc != 1 {
			continue
		}
		sa, serr := unix.Getsockname(fd)
		if in4, ok := sa.(*unix.SockaddrInet4); serr != nil || !ok || in4.Port != port {
			continue
		}
		proto, perr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
		if perr != nil {
			t.Fatal(perr)
		}
		return proto, true
	}
	return 0, false
}
