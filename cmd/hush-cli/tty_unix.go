//go:build darwin || freebsd || netbsd || openbsd || dragonfly || linux

package main

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func ttyIsTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGetTermios)
	return err == nil
}

// ttyReadPassword prompts on w and reads one line from the terminal f with
// echo off, restoring the terminal state afterwards.
func ttyReadPassword(f *os.File, w io.Writer) (string, error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return "", err
	}
	noEcho := *old
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	noEcho.Iflag |= unix.ICRNL
	outf(w, "%s", "Password: ")
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &noEcho); err != nil {
		return "", err
	}
	defer func() {
		if rerr := unix.IoctlSetTermios(fd, ioctlSetTermios, old); rerr != nil {
			outf(w, "\nhush-cli: warning: could not turn terminal echo back on (run \"stty echo\"): %v", rerr)
		}
		outln(w)
	}()
	return readLine(f, 4096)
}
