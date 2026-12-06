//go:build !(darwin || freebsd || netbsd || openbsd || dragonfly || linux)

package main

import (
	"errors"
	"io"
	"os"
)

func ttyIsTerminal(*os.File) bool { return false }

func ttyReadPassword(*os.File, io.Writer) (string, error) {
	return "", errors.New("password prompts are not supported on this platform")
}
