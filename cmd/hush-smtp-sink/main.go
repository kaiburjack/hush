// Command hush-smtp-sink is a development/test SMTP server that accepts
// every mail and appends it as one JSON line to a file (or stdout). It is
// used by the end-to-end tests and `make dev`; never expose it publicly.
//
//	hush-smtp-sink -addr 127.0.0.1:2525 -out mails.ndjson [-tls none|starttls|implicit] [-user u [-password-file PATH]]
//
// With -user, AUTH PLAIN is required; the password comes from the
// HUSH_SMTP_SINK_PASSWORD environment variable or from -password-file (its
// first line), never from the command line, where other local users (ps)
// and shell history would see it.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/HBTGmbH/hush/internal/mail/mailtest"
)

func main() {
	if err := run(os.Args[1:], os.Getenv, nil); err != nil {
		fmt.Fprintln(os.Stderr, "hush-smtp-sink:", err)
		os.Exit(1)
	}
}

// passwordEnv holds the AUTH password for -user.
const passwordEnv = "HUSH_SMTP_SINK_PASSWORD" //nolint:gosec // G101: the name of an environment variable, not a credential

// sinkPassword returns the AUTH password for user: from -password-file
// (first line) or the environment (read through getenv). A user without a
// password is refused.
func sinkPassword(user, file string, getenv func(string) string) (string, error) {
	pass := getenv(passwordEnv)
	if file != "" {
		b, err := os.ReadFile(file) //nolint:gosec // G304: the operator names the password file
		if err != nil {
			return "", fmt.Errorf("-password-file: %w", err)
		}
		pass, _, _ = strings.Cut(string(b), "\n")
		pass = strings.TrimSuffix(pass, "\r")
	}
	switch {
	case user == "" && file != "":
		return "", fmt.Errorf("-password-file needs -user")
	case user == "":
		return "", nil // no AUTH
	case user != "" && pass == "":
		return "", fmt.Errorf("-user needs a password: set %s or use -password-file", passwordEnv)
	}
	return pass, nil
}

// run starts the sink and blocks until SIGINT/SIGTERM, or until stop is
// closed (tests). ready, if set, receives the listening address. getenv
// reads the environment (os.Getenv).
func run(args []string, getenv func(string) string, ready func(addr string, stop chan<- struct{})) error {
	fs := flag.NewFlagSet("hush-smtp-sink", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:2525", "listen address")
	out := fs.String("out", "-", "file to append JSON lines to (- = stdout)")
	mode := fs.String("tls", "none", "none | starttls (self-signed) | implicit (self-signed)")
	user := fs.String("user", "", "require AUTH PLAIN with this user (password: env "+passwordEnv+" or -password-file)")
	passFile := fs.String("password-file", "", "read the password for -user from the first line of this file")
	argvPass := fs.String("password", "", "not supported: use env "+passwordEnv+" or -password-file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *argvPass != "" {
		return fmt.Errorf("-password on the command line is visible to other local users (ps) and in shell history; use env %s or -password-file", passwordEnv)
	}
	pass, perr := sinkPassword(*user, *passFile, getenv)
	if perr != nil {
		return perr
	}
	var w io.Writer = os.Stdout
	var file *os.File // set when writing to a file we opened; only that one is synced
	if *out != "-" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer func() {
			if cerr := f.Close(); cerr != nil {
				log.Printf("close %s: %v", *out, cerr)
			}
		}()
		w, file = f, f
	}
	opts := mailtest.Options{User: *user, Password: pass}
	switch *mode {
	case "none":
	case "starttls":
		opts.StartTLS = true
	case "implicit":
		opts.Implicit = true
	default:
		return fmt.Errorf("-tls must be none, starttls or implicit")
	}
	var mu sync.Mutex
	enc := json.NewEncoder(w)
	opts.OnMessage = func(m mailtest.Message) {
		mu.Lock()
		defer mu.Unlock()
		if err := enc.Encode(m); err != nil {
			log.Printf("write: %v", err)
		}
		if file != nil {
			if err := file.Sync(); err != nil {
				log.Printf("sync: %v", err)
			}
		}
	}
	srv, err := mailtest.Start(*addr, opts)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := srv.Close(); cerr != nil {
			log.Printf("close listener: %v", cerr)
		}
	}()
	log.Printf("hush-smtp-sink listening on %s (tls=%s), writing to %s", srv.Addr(), *mode, *out)
	stop := make(chan struct{})
	if ready != nil {
		ready(srv.Addr(), stop)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	select {
	case <-sig:
	case <-stop:
	}
	return nil
}
