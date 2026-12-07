// Command hush-cli shares and opens Hush secrets from the command line.
// Encryption happens locally with the same format as the web app
// (docs/DESIGN.md §1, §4.11): the server never sees the key or plaintext.
//
//	echo -n 's3cret' | hush-cli send --url https://hush.example.com
//	hush-cli send --file report.pdf --expiration 1d --one-time=false
//	hush-cli open 'https://hush.example.com/s/<id>#<key>'
//	hush-cli request create --url https://hush.example.com --label-file label.txt --key-out req.json
//	echo -n 'answer' | HUSH_LINK='https://hush.example.com/r/<id>#<fp>.<key>' hush-cli respond
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
)

// Exit codes.
const (
	exitOK     = 0
	exitUsage  = 1 // bad flags, input or local policy check
	exitServer = 2 // network or server error
	exitCrypto = 3 // decryption failure or authentication/authorisation refused
	// Secret requests.
	exitClosed  = 4 // the request is expired, revoked, already answered, unknown, or its key changed
	exitPending = 5 // no reply yet (fetch too early, status --wait timed out)
	// exitInterrupted: stopped by Ctrl-C (SIGINT), as shells report it (128+2).
	// SIGTERM and SIGHUP stop the CLI the same way; runMain then exits with
	// 128+15 or 128+1.
	exitInterrupted = 130
)

var version = "dev"

// cliError carries an exit code and a one-line message for stderr.
type cliError struct {
	code int
	msg  string
}

func (e *cliError) Error() string { return e.msg }

func usageErr(format string, a ...any) error {
	return &cliError{exitUsage, fmt.Sprintf(format, a...)}
}
func serverErr(format string, a ...any) error {
	return &cliError{exitServer, fmt.Sprintf(format, a...)}
}
func cryptoErr(format string, a ...any) error {
	return &cliError{exitCrypto, fmt.Sprintf(format, a...)}
}

// env abstracts the process environment for tests.
type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         func(string) string
	homeDir        func() (string, error)

	// Test seams; nil means the real ones.
	clk      *clock    // time source for retries and waits (realClock)
	timeouts *timeouts // defaults under --timeout/--idle-timeout and env
	isTTY    func(io.Reader) bool
	isTermW  func(io.Writer) bool // is stdout a terminal
	prompt   func(r io.Reader, w io.Writer) (string, error)
	files    *fileOps
}

func (e env) clock() clock {
	if e.clk != nil {
		return *e.clk
	}
	return realClock
}

func (e env) stdinIsTTY() bool {
	if e.isTTY != nil {
		return e.isTTY(e.stdin)
	}
	return stdinIsTTY(e.stdin)
}

// stdoutIsTerminal: output goes to a terminal (not a pipe or file).
func (e env) stdoutIsTerminal() bool {
	if e.isTermW != nil {
		return e.isTermW(e.stdout)
	}
	return isTerminal(e.stdout)
}

// promptPassword reads a password from the terminal; Ctrl-C (ctx) aborts it.
func (e env) promptPassword(ctx context.Context) (string, error) {
	if e.prompt != nil {
		return e.prompt(e.stdin, e.stderr)
	}
	return promptPassword(ctx, e.stdin, e.stderr)
}

const usageText = `hush-cli: share secrets end-to-end encrypted with a Hush server.

Usage:
  hush-cli send [flags] < secret           encrypt stdin and print a share link
  hush-cli send --file PATH [flags]        encrypt and upload a file
  hush-cli send --generate [flags]         make a new password, share it, and show it once on stderr
  hush-cli open LINK [flags]               decrypt a share link to stdout (or a file)
  hush-cli open - [flags]                  same, reading LINK from the first line of stdin
  hush-cli request create --key-out FILE [flags]   ask someone for a secret; prints the link for them
  hush-cli request status --key FILE [--wait]      show (or wait for) the request's status
  hush-cli request fetch --key FILE [-o PATH]      collect and decrypt the reply (works once)
  hush-cli request revoke --key FILE               cancel the request (deletes an uncollected reply)
  hush-cli request rotate --key FILE               replace the request's key pair; prints the new link
  hush-cli respond LINK [--file PATH] < reply      answer a request (LINK may be "-" or HUSH_LINK)
  hush-cli version

Send flags:
  --url URL            public Hush URL used in links, without query or fragment (env HUSH_URL)
  --api URL            API base URL if different from --url (env HUSH_API)
  --api-token TOKEN    API token for servers that require sign-in (env HUSH_API_TOKEN);
                       a token from the env or config file is only sent to the
                       configured server (HUSH_API/HUSH_URL or the config file)
  --expiration DUR     e.g. 1h, 1d, 1w, 90d, 1d12h (default: the server's default
                       expiry; env HUSH_EXPIRATION)
  --one-time BOOL      delete after the first view (default true; env HUSH_ONE_TIME)
  --file PATH          send a file instead of stdin
  --note TEXT          note shown with a file (visible in ps; prefer --note-file)
  --note-file PATH     read the note from a file ("-" = stdin)
  --password-stdin     read a password from the first line of stdin (env HUSH_PASSWORD)
  --separate-key       print the link and the key on separate lines
  --recipient EMAIL    only this signed-in recipient may open it (needs --api-token)
  --receipt BOOL       create a read receipt (default: server policy)
  --generate           the secret is a new random password (stdin is ignored, not even
                       read; not with --file); it is printed once on stderr with its
                       strength, also when stderr is not a terminal, and the link goes
                       to stdout
  --length N           (--generate) characters, 8-128 (default 20)
  --upper BOOL, --lower BOOL, --digits BOOL, --symbols BOOL
                       (--generate) character classes, each at least once (default all
                       true; symbols: !#$%&()*+,-./:;<=>?@[]^_{|}~)
  --avoid-lookalikes   (--generate) leave out I l 1 | O 0 o
  --passphrase         (--generate) words from the EFF large wordlist instead
  --words N            (--passphrase) number of words, 3-20 (default 6)
  --separator SEP      (--passphrase) "-" (default), ".", "_", space or none
  --capitalize         (--passphrase) capitalise each word
  --add-digit          (--passphrase) add one random digit after a random word
  --config PATH        config file (default ~/.config/hush/config.yaml)
  --timeout DUR        limit for each API call (default 2m; env HUSH_TIMEOUT)
  --idle-timeout DUR   abort an upload, download or wait for a response after
                       this long without progress (default 90s; env HUSH_IDLE_TIMEOUT)

Open flags:
  --key KEY            decryption key, if the link has none
  --password-stdin     read the password from stdin (env HUSH_PASSWORD); without
                       either, a terminal asks for it, and asks again (up to 5
                       tries) after a wrong one: the opened secret stays in memory
                       meanwhile. A wrong --password-stdin password is not asked
                       again (a one-time secret is then lost)
  --api URL            API base URL (default: the link's origin)
  -o, --output PATH    write to PATH ("-" = stdout, not for a file on a terminal); files
                       default to their original name in the working directory, or in
                       a new private temp directory if it is not writable
  --require-password   fail before opening unless --password-stdin or HUSH_PASSWORD
                       is given (on servers that hide password protection, a
                       missing password is only noticed after opening)
  --force              overwrite an existing -o file (a name chosen by the sender
                       never replaces an existing file: "name (1).ext" is used)
  --api-token TOKEN    as for send (env HUSH_API_TOKEN; only sent to the configured server)
  --timeout DUR, --idle-timeout DUR, --config PATH   as for send
  env HUSH_LINK        the link, if no LINK argument is given

Request flags (secret requests: someone sends you a secret, end-to-end encrypted):
  --key-out PATH       (create, required) write the private request key to this new file
                       (mode 0600, never overwritten); it is the same JSON as the browser's
                       export on /request, so the browser can import it and --key reads
                       browser exports. The key and manage token are never printed.
  --key PATH           (status, fetch, revoke, rotate) the request key file
  --label TEXT         (create) what you ask for, shown to the responder (end-to-end
                       encrypted; prefer --label-file)
  --label-file PATH    (create) read the label from a file
  --note-file PATH     (create) a longer note for the responder, if the server allows notes
  --expires DUR        (create) how long the link works (default: the longest preset)
  --response-expires DUR  (create) how long the reply is kept (default: the server's default)
  --wait               (status) poll until the request is answered, revoked or expired
  --interval DUR       (status --wait) time between checks (default 10s)
  --timeout DUR        (status --wait) stop waiting after DUR, e.g. 30m or 2d (exit 5);
                       otherwise the limit for each API call, as for send
  -o, --output PATH, --force   (fetch) as for open
  --url, --api, --api-token, --config, --idle-timeout   as for send (key files name no
                       server, so --url, HUSH_URL or the config file is required)

Respond flags:
  --file PATH          reply with a file instead of text from stdin
  --retry              if sending fails with an unknown outcome, check the request and, only
                       if it is still open, send the same encrypted reply once more
  --api, --api-token, --timeout, --idle-timeout, --config   as for open
  respond checks the request's key against the fingerprint in the link, decrypts its
  label and note with the link's key, and refuses (showing nothing) if either fails.

Keeping secrets off the command line: arguments are visible to other local
users (ps) and end up in shell history, so hush-cli warns about --api-token,
--key, --label, --note and links with their key. Prefer HUSH_API_TOKEN or the config file
for tokens, "open -" (LINK on stdin; with --password-stdin the password is the second
line), "respond -" or HUSH_LINK for links, --note-file (or --note-file - for stdin) for
notes and --label-file for request labels.

Exit codes: 0 ok, 1 usage, 2 server/network, 3 decryption or access refused,
4 request closed (expired, revoked, already answered, unknown, or its key replaced),
5 no reply yet (fetch before a reply, a reply still uploading, or status --wait
timed out), 130 interrupted (Ctrl-C; 143 for SIGTERM, 129 for SIGHUP). Interrupted, hush-cli
removes partial downloads and says whether a one-time secret is gone.
`

func main() {
	os.Exit(runMain())
}

// runMain runs the CLI with the real environment; split from main so the
// signal handler is released before os.Exit.
func runMain() int {
	e := env{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv, homeDir: os.UserHomeDir}
	return runWithSignals(os.Args[1:], e)
}

// stopSignals cancel a running command instead of killing the process:
// Ctrl-C, kill's default SIGTERM and SIGHUP (the terminal was closed). The
// command then cleans up, above all the temp file a download decrypts into,
// and says what happened to a one-time secret. (Windows delivers SIGTERM for
// console close, logoff and shutdown; SIGHUP never arrives there.)
var stopSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}

// runWithSignals runs a command that the stop signals cancel. Interrupted,
// it exits as shells report a signal: 128 + its number.
func runWithSignals(args []string, e env) int {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, stopSignals...)
	defer signal.Stop(sigs)
	var got atomic.Value // os.Signal
	go func() {
		select {
		case s := <-sigs:
			got.Store(s)
			cancel()
		case <-ctx.Done():
		}
	}()
	code := run(ctx, args, e)
	if s, ok := got.Load().(syscall.Signal); ok && code == exitInterrupted {
		return 128 + int(s)
	}
	return code
}

func run(ctx context.Context, args []string, e env) int {
	if len(args) == 0 {
		outf(e.stderr, "%s", usageText)
		return exitUsage
	}
	var err error
	switch args[0] {
	case "send":
		err = cmdSend(ctx, args[1:], e)
	case "open":
		err = cmdOpen(ctx, args[1:], e)
	case "request":
		err = cmdRequest(ctx, args[1:], e)
	case "respond":
		err = cmdRespond(ctx, args[1:], e)
	case "version", "--version":
		outln(e.stdout, "hush-cli", version)
		return exitOK
	case "help", "-h", "--help":
		outf(e.stdout, "%s", usageText)
		return exitOK
	default:
		outf(e.stderr, "hush-cli: unknown command %q\n\n%s", args[0], usageText)
		return exitUsage
	}
	if err == nil {
		return exitOK
	}
	// Interrupted (Ctrl-C): whatever the command reported, exit 130.
	interrupted := ctx.Err() != nil
	var ce *cliError
	if errors.As(err, &ce) {
		// Messages may quote the server (errors, codes): never let them drive
		// the terminal.
		outln(e.stderr, "hush-cli: "+termSafe(strings.TrimSpace(ce.msg), false))
		if interrupted {
			return exitInterrupted
		}
		return ce.code
	}
	if errors.Is(err, context.Canceled) {
		outln(e.stderr, "hush-cli: interrupted")
		return exitInterrupted
	}
	outln(e.stderr, "hush-cli: "+termSafe(err.Error(), false))
	if interrupted {
		return exitInterrupted
	}
	return exitServer
}
