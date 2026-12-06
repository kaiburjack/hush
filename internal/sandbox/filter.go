package sandbox

import "golang.org/x/net/bpf"

// Values from linux/seccomp.h, linux/in.h and asm/unistd_x32.h (stable
// kernel ABI), spelled out here so the filter builds, and is tested, on
// every OS.
const (
	seccompRetAllow = 0x7fff0000 // SECCOMP_RET_ALLOW
	seccompRetErrno = 0x00050000 // SECCOMP_RET_ERRNO; the errno goes in the low 16 bits
	errnoEPERM      = 1
	x32SyscallBit   = 0x40000000 // __X32_SYSCALL_BIT
	ipprotoMPTCP    = 262        // IPPROTO_MPTCP

	// Offsets in struct seccomp_data (native byte order): int nr; __u32
	// arch; __u64 instruction_pointer; __u64 args[6].
	offNr   = 0
	offArch = 4
	// The low 32 bits of args[2] (socket's protocol, an int) on the
	// little-endian release architectures (amd64, arm64).
	offArg2Low = 16 + 2*8
)

// syscalls are one architecture's numbers for the filter.
type syscalls struct {
	auditArch                        uint32 // AUDIT_ARCH_* of native syscalls
	execve, execveat                 uint32
	listen                           uint32
	socket, socketpair, ioUringSetup uint32
	denyX32                          bool // amd64: the x32 ABI shares the syscall table
}

// sandboxFilter is the seccomp program:
//   - syscalls made with another architecture's calling convention (i386
//     int 0x80 on amd64, AArch32 compat on arm64) fail: their numbers
//     differ, so they cannot be checked against ours, and Go never makes
//     them. On amd64 every x32 ABI syscall fails for the same reason.
//   - execve and execveat fail: no program can be started.
//   - listen fails: every Hush listener is listening before the filter is
//     installed. Landlock checks only bind, and listen on an unbound
//     socket binds it to a random port without one.
//   - socket and socketpair with protocol IPPROTO_MPTCP fail: Landlock's
//     TCP bind rule does not cover Multipath TCP, so a listener on another
//     port could otherwise be opened.
//   - io_uring_setup fails: io_uring's IORING_OP_SOCKET and
//     IORING_OP_LISTEN create and listen on sockets without the syscalls,
//     out of seccomp's sight. Go does not use io_uring.
//
// Everything else is allowed. Every denial is EPERM.
func sandboxFilter(s syscalls) []bpf.Instruction {
	type step struct {
		label           string // this instruction's name, as a jump target
		ins             bpf.Instruction
		ifTrue, ifFalse string // JumpIf targets ("" = the next instruction)
	}
	isNr := func(nr uint32, target string) step {
		return step{ins: bpf.JumpIf{Cond: bpf.JumpEqual, Val: nr}, ifTrue: target}
	}
	steps := []step{
		// A = arch; anything but ours -> deny.
		{ins: bpf.LoadAbsolute{Off: offArch, Size: 4}},
		{ins: bpf.JumpIf{Cond: bpf.JumpEqual, Val: s.auditArch}, ifFalse: "deny"},
		// A = syscall number.
		{ins: bpf.LoadAbsolute{Off: offNr, Size: 4}},
	}
	if s.denyX32 {
		// Numbers with __X32_SYSCALL_BIT set -> deny.
		steps = append(steps, step{ins: bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: x32SyscallBit}, ifTrue: "deny"})
	}
	steps = append(steps,
		isNr(s.execve, "deny"),
		isNr(s.execveat, "deny"),
		isNr(s.listen, "deny"),
		isNr(s.ioUringSetup, "deny"),
		isNr(s.socket, "protocol"),
		isNr(s.socketpair, "protocol"),
		step{ins: bpf.RetConstant{Val: seccompRetAllow}},
		// socket/socketpair(domain, type, protocol): A = protocol;
		// IPPROTO_MPTCP -> deny, anything else -> allow.
		step{label: "protocol", ins: bpf.LoadAbsolute{Off: offArg2Low, Size: 4}},
		step{ins: bpf.JumpIf{Cond: bpf.JumpEqual, Val: ipprotoMPTCP}, ifTrue: "deny"},
		step{ins: bpf.RetConstant{Val: seccompRetAllow}},
		step{label: "deny", ins: bpf.RetConstant{Val: seccompRetErrno | errnoEPERM}},
	)

	// Resolve the labels: a conditional jump skips the given number of
	// following instructions (forward only, at most 255).
	at := map[string]int{}
	for i, st := range steps {
		if st.label != "" {
			at[st.label] = i
		}
	}
	skip := func(from int, label string) uint8 {
		if label == "" {
			return 0
		}
		return uint8(at[label] - from - 1) //nolint:gosec // G115: targets lie ahead, within a dozen instructions
	}
	prog := make([]bpf.Instruction, len(steps))
	for i, st := range steps {
		if j, ok := st.ins.(bpf.JumpIf); ok {
			j.SkipTrue, j.SkipFalse = skip(i, st.ifTrue), skip(i, st.ifFalse)
			st.ins = j
		}
		prog[i] = st.ins
	}
	return prog
}
