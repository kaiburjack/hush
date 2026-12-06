package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

var secretIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

type parsedLink struct {
	base string // scheme://host[/prefix]
	id   string
	key  string // fragment (may be empty)
}

// parseLink accepts links produced by the web UI and the CLI:
// {base}/s/{id}[#{b64u(linkKey)}]. Error messages never repeat the key.
func parseLink(raw string) (parsedLink, error) {
	u, err := url.Parse(hushcrypto.TrimASCIISpace(raw)) // only ASCII whitespace around a pasted link
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return parsedLink{}, usageErr("open: %s is not a Hush link (https://…/s/ID#KEY)", redactURL(raw))
	}
	// "https://bank.example@evil.example/s/…" reads like bank.example but
	// goes to evil.example; real Hush links never carry credentials.
	if u.User != nil {
		return parsedLink{}, usageErr("open: %s contains a user name or password; Hush links never do", redactURL(raw))
	}
	// Work on the escaped path: decoding "%3F" or "%09" into the base would
	// put a query or control characters into every API URL.
	p := u.EscapedPath()
	i := strings.LastIndex(p, "/s/")
	if i < 0 {
		return parsedLink{}, usageErr("open: %s is not a Hush link (https://…/s/ID#KEY)", redactURL(raw))
	}
	id := strings.TrimSuffix(p[i+3:], "/")
	if !secretIDRe.MatchString(id) {
		return parsedLink{}, usageErr("open: the link has an invalid secret ID")
	}
	return parsedLink{base: u.Scheme + "://" + u.Host + p[:i], id: id, key: u.Fragment}, nil
}

func cmdOpen(ctx context.Context, args []string, e env) error {
	fs := flagSet("open")
	keyF := fs.String("key", "", "")
	pwStdin := fs.Bool("password-stdin", false, "")
	apiF := fs.String("api", "", "")
	tokenF := fs.String("api-token", "", "")
	outF := fs.String("output", "", "")
	fs.StringVar(outF, "o", "", "")
	force := fs.Bool("force", false, "")
	cfgF := fs.String("config", "", "")
	requirePw := fs.Bool("require-password", false, "")
	toF := addTimeoutFlags(fs)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	// The link (and its key) can come from stdin or HUSH_LINK so that it
	// never shows up in ps output or shell history.
	var rawLink string
	switch {
	case len(pos) == 1 && pos[0] == "-":
		if rawLink, err = readLine(e.stdin, 8192); err != nil {
			return usageErr("open: reading the link from stdin: %v", err)
		}
		if strings.TrimSpace(rawLink) == "" {
			return usageErr("open: no link on stdin")
		}
	case len(pos) == 1:
		rawLink = pos[0]
	case len(pos) == 0 && e.getenv("HUSH_LINK") != "":
		rawLink = e.getenv("HUSH_LINK")
	default:
		return usageErr("open: expected exactly one link (or \"-\" to read it from stdin, or HUSH_LINK)")
	}
	link, err := parseLink(rawLink)
	if err != nil {
		return err
	}
	to, err := toF.resolve(e)
	if err != nil {
		return err
	}
	if *keyF != "" {
		outln(e.stderr, "hush-cli: warning: --key on the command line is visible to other local users and in shell history; prefer \"open -\" with LINK#KEY on stdin, or HUSH_LINK")
	}
	keyStr := pick(*keyF, link.key)
	if keyStr == "" {
		return usageErr("open: the link has no key; pass it with --key")
	}
	linkKey, err := hushcrypto.DecodeB64Strict(keyStr)
	if err != nil || len(linkKey) != hushcrypto.LinkKeySize {
		return usageErr("open: the decryption key is not valid")
	}
	cfg, err := loadConfig(*cfgF, flagWasSet(fs, "config"), e)
	if err != nil {
		return err
	}
	api := pick(*apiF, link.base)
	c, err := newClient(api, chooseToken(e, cfg, *tokenF, api))
	if err != nil {
		return err
	}
	c.setTimeouts(to)
	c.clk = e.clock()
	return openSecret(ctx, c, e, openParams{id: link.id, linkKey: linkKey, out: *outF, force: *force, pwStdin: *pwStdin, requirePw: *requirePw})
}

// openParams says which secret to open and where its contents go.
type openParams struct {
	id               string
	linkKey          []byte
	out              string // "" = stdout for text, the sender's (sanitised) name for files
	force            bool
	pwStdin          bool
	requirePw        bool
	onlyPasswordless bool // a request reply: never password protected
}

// outputMode checks an explicit -o before opening (opening a one-time secret
// destroys it); it is checked again, atomically, when the file is written.
func outputMode(out string, force bool) (saveMode, error) {
	mode := saveUnique
	if out != "" && out != "-" {
		mode = saveExclusive
		if force {
			mode = saveOverwrite
		}
		if fi, err := os.Lstat(out); err == nil {
			if fi.IsDir() {
				return mode, usageErr("open: %s is a directory; give a file name", out)
			}
			if !force {
				return mode, usageErr("open: %s already exists (use --force to overwrite)", out)
			}
		}
	}
	return mode, nil
}

// openSecret opens (and, if one-time, burns) a secret and writes its
// contents: the status lookup first, then one never-retried open, then
// decryption and a safe, exclusive write.
func openSecret(ctx context.Context, c *client, e env, p openParams) error {
	out, linkKey := p.out, p.linkKey
	mode, merr := outputMode(out, p.force)
	if merr != nil {
		return merr
	}
	sv := saver{mode: mode, id: p.id, stderr: e.stderr, fs: e.files}

	// Scripts can insist on a password source before anything is opened.
	if p.requirePw && !p.pwStdin && e.getenv("HUSH_PASSWORD") == "" {
		return usageErr("open: --require-password: no password given (use --password-stdin or HUSH_PASSWORD); nothing was opened")
	}

	prefetch, err := c.prefetchSecret(ctx)
	if err != nil {
		return err
	}
	var st secretStatus
	var password string
	if prefetch {
		// Look before opening: opening a one-time secret destroys it.
		if err = c.call(ctx, request{method: http.MethodGet, path: "/api/secrets/" + url.PathEscape(p.id), retry: true}, &st); err != nil {
			if m := openErrorMessage(err); m != nil {
				return m
			}
			return asCLI(err)
		}
		if !st.Ready {
			return serverErr("open: the file for this secret is still being uploaded; try again shortly")
		}
		if st.Restricted || st.RequireAuth {
			return cryptoErr("open: this secret requires signing in; open the link in a browser")
		}
		if st.PasswordProtected && p.onlyPasswordless {
			return cryptoErr("open: the server says this reply is password protected, which replies never are; nothing was opened")
		}
		if st.PasswordProtected {
			if p.pwStdin {
				if password, err = readPasswordLine(e.stdin); err != nil {
					return err
				}
			} else if password = e.getenv("HUSH_PASSWORD"); password == "" {
				return usageErr("open: this secret is password protected: use --password-stdin or HUSH_PASSWORD (nothing was opened)")
			}
		}
	} else {
		// The server answers 404 to every status lookup (Yopass's
		// prefetch_secret=false), so nothing is known before opening.
		outln(e.stderr, "Note: this server hides whether a secret is one-time; opening may destroy it.")
		st.OneTime = true // for messages: assume the worst
	}

	// Anything written to disk goes through a temp file in the destination
	// directory: create it now, so an unwritable destination fails before
	// opening (which may destroy a one-time secret), not after.
	if dir, ok := outputDir(out, !prefetch || st.HasFile); ok {
		pre, perr := prepareTemp(dir)
		if perr != nil {
			return usageErr("open: cannot write to %s: %v. Nothing was opened: the secret is unchanged on the server", termSafe(dir, false), unwrapPathError(perr))
		}
		defer pre.discard()
		sv.pre = pre
	}

	// Opening is not idempotent (it burns a one-time secret): never retried.
	var o openResp
	if err = c.call(ctx, request{method: http.MethodPost, path: "/api/secrets/" + url.PathEscape(p.id) + "/open"}, &o); err != nil {
		lost := "The secret may already have been opened on the server; try the link once more"
		if st.OneTime {
			lost = "This one-time secret may already have been destroyed on the server; if it no longer opens, ask the sender for a new one"
		}
		var ae *apiError
		if errors.As(err, &ae) {
			if ae.Code == "outcome_unknown" {
				// The server could not tell whether it burned the secret.
				return serverErr("open: %v. %s", ae, lost)
			}
			if m := openErrorMessage(err); m != nil {
				return m
			}
			return asCLI(err)
		}
		if errors.Is(err, context.Canceled) {
			return serverErr("open: interrupted while opening. %s", lost)
		}
		return serverErr("open: the connection failed while opening the secret: %v. %s", err, lost)
	}
	burned := ""
	if o.OneTime {
		burned = " The one-time secret has now been destroyed."
	}
	sv.oneTime = o.OneTime
	env, err := hushcrypto.DecodeB64Strict(o.Ciphertext)
	if err != nil {
		return serverErr("open: the server returned malformed data")
	}
	if !prefetch {
		// Only now do we learn (from the envelope header) whether a password
		// is needed. The ciphertext is in memory: reading it late loses nothing.
		if info, perr := hushcrypto.ParseEnvelope(env); perr == nil && info.PasswordProtected {
			if p.onlyPasswordless {
				return cryptoErr("open: the reply is password protected, which replies never are; it was modified")
			}
			if password, err = passwordAfterOpen(e, p.pwStdin); err != nil {
				return err
			}
		}
	}
	plain, keys, err := hushcrypto.OpenEnvelope(env, linkKey, password)
	if err != nil {
		switch {
		case errors.Is(err, hushcrypto.ErrPasswordRequired):
			return usageErr("open: this secret is password protected.%s", burned)
		case errors.Is(err, hushcrypto.ErrWrongKey):
			return cryptoErr("open: decryption failed: wrong key or password, or the secret was modified.%s", burned)
		}
		return cryptoErr("open: %v.%s", err, burned)
	}
	payload, err := hushcrypto.ParsePayload(plain)
	if err != nil {
		return cryptoErr("open: %v", err)
	}
	switch pl := payload.(type) {
	case *hushcrypto.TextPayload:
		return writeText(e, out, sv, pl.Text)
	case *hushcrypto.FilePayload:
		if o.DownloadURL == nil || o.DownloadToken == nil {
			return serverErr("open: the server did not provide a download for this file")
		}
		return downloadFile(ctx, c, e, *o.DownloadURL, *o.DownloadToken, pl, keys, out, sv)
	}
	return cryptoErr("open: unexpected payload")
}

func writeText(e env, out string, sv saver, text string) error {
	if out == "" || out == "-" {
		return printText(e, text)
	}
	_, err := sv.save(out, func(w io.Writer) (int64, error) {
		n, err := io.WriteString(w, text)
		return int64(n), err
	})
	var we *diskWriteErr
	if errors.As(err, &we) {
		// The text is in memory and (if one-time) already gone from the
		// server: hand it over on stdout rather than lose it.
		if perr := printText(e, text); perr != nil {
			return usageErr("open: writing %s failed (%v), and so did printing it to stdout (%v).%s", termSafe(out, false), we.err, perr, sv.lostNote())
		}
		note := " The secret was not destroyed: it can be opened again until it expires."
		if sv.oneTime {
			note = " The one-time secret has been destroyed on the server: the text above is the only copy."
		}
		return usageErr("open: writing %s failed: %v. The text was printed to stdout instead.%s", termSafe(out, false), we.err, note)
	}
	return err
}

// printText writes a text secret to stdout.
func printText(e env, text string) error {
	if isTerminal(e.stdout) {
		// On a terminal the sender's text must not drive it (escape
		// sequences); piped or redirected output stays byte-exact.
		text = termSafe(text, true)
	}
	_, err := io.WriteString(e.stdout, text)
	if err == nil && isTerminal(e.stdout) && !strings.HasSuffix(text, "\n") {
		_, err = io.WriteString(e.stdout, "\n")
	}
	return err
}

// outputDir is the directory a secret will be saved in, if it goes to
// disk: the -o path's directory, or the working directory for a file saved
// under the sender's name (mayBeFile: the secret may be a file).
func outputDir(out string, mayBeFile bool) (string, bool) {
	switch {
	case out == "-":
		return "", false
	case out != "":
		return filepath.Clean(filepath.Dir(out)), true
	case mayBeFile:
		return ".", true
	}
	return "", false
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// safeFileName reduces a sender-chosen name to a plain, harmless base name,
// or "" if nothing safe is left. It rejects path tricks ("..", separators,
// drive letters), control and bidi characters and Windows device names
// (CON, NUL.txt, COM1, ...); it strips invisible format characters and
// slash lookalikes, trailing dots, and turns leading dots and dashes into
// "_" so a sender cannot create a dotfile (.bashrc) or an option-like name
// (-rf) in the recipient's directory.
func safeFileName(name string) string {
	if !utf8.ValidString(name) {
		return ""
	}
	name = path.Base(strings.ReplaceAll(name, "\\", "/"))
	for _, r := range name {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '/' || r == ':' ||
			!unicode.IsGraphic(r) && !unicode.Is(unicode.Cf, r) { // line/paragraph separators, private use, ...
			return ""
		}
	}
	name = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || isSlashLookalike(r) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimRightFunc(strings.TrimSpace(name), func(r rune) bool { return r == '.' || unicode.IsSpace(r) })
	if name == "" || len(name) > 255 {
		return ""
	}
	i := strings.IndexFunc(name, func(r rune) bool { return r != '.' && r != '-' })
	if i < 0 {
		i = len(name) // only dashes (dots were trimmed): "-" would be an option
	}
	name = strings.Repeat("_", i) + name[i:]
	if isWindowsDeviceName(name) {
		return ""
	}
	return name
}

func isSlashLookalike(r rune) bool {
	switch r {
	case '\u2215', '\u2044', '\uFF0F', '\u29F8', '\u2571', '\u29F5', '\uFE68', '\uFF3C':
		return true
	}
	return false
}

// isWindowsDeviceName reports names Windows maps to devices whatever their
// extension: CON, PRN, AUX, NUL, COM0-9, LPT0-9 (also with superscript
// digits), compared case-insensitively on the part before the first dot.
func isWindowsDeviceName(name string) bool {
	stem := name
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if r := []rune(stem); len(r) == 4 && (string(r[:3]) == "COM" || string(r[:3]) == "LPT") {
		return r[3] >= '0' && r[3] <= '9' || r[3] == '¹' || r[3] == '²' || r[3] == '³'
	}
	return false
}

func downloadFile(ctx context.Context, c *client, e env, downloadURL, token string, meta *hushcrypto.FilePayload, keys hushcrypto.Keys, out string, sv saver) error {
	// The download must stay on the same server: only accept an API path.
	du, err := url.Parse(downloadURL)
	if err != nil || du.IsAbs() || du.Host != "" || !strings.HasPrefix(du.Path, "/api/") {
		return serverErr("open: the server returned an unexpected download location")
	}
	res, err := c.send(ctx, request{method: http.MethodGet, path: du.Path, headers: map[string]string{"X-Download-Token": token}})
	if err != nil {
		return asCLI(err)
	}
	defer func() { _ = res.Body.Close() }() // read side: the decrypt result is what counts
	// The encrypted size follows from the authenticated metadata: anything
	// else is refused before (Content-Length) or while (capReader) it is
	// written, instead of filling the disk first.
	want := hushcrypto.EncryptedSize(meta.Size, meta.ChunkSize)
	if res.ContentLength >= 0 && res.ContentLength != want {
		return cryptoErr("open: the server is sending %d bytes, but this file is %d bytes encrypted; it was modified", res.ContentLength, want)
	}
	body := &capReader{r: res.Body, left: want}
	decrypt := func(w io.Writer) (int64, error) {
		n, derr := hushcrypto.DecryptStream(w, body, keys.File, meta.Nonce, meta.ChunkSize)
		if derr != nil {
			switch {
			case errors.Is(derr, errOversize):
				return n, cryptoErr("open: the file could not be decrypted: %v (expected %d bytes)", derr, want)
			case errors.Is(derr, hushcrypto.ErrWrongKey) || errors.Is(derr, hushcrypto.ErrMalformed):
				return n, cryptoErr("open: the file could not be decrypted: it is incomplete or was modified")
			}
			if ctx.Err() != nil {
				return n, ctx.Err()
			}
			if tw, ok := w.(*trackWriter); ok && tw.err != nil {
				return n, derr // a local write failure: save reports it
			}
			return n, serverErr("open: download failed: %v.%s", derr, sv.lostNote())
		}
		if n != meta.Size {
			return n, cryptoErr("open: the file has %d bytes, expected %d", n, meta.Size)
		}
		return n, nil
	}
	if meta.Note != "" {
		// Indent continuation lines so a note cannot fake our own output.
		outf(e.stderr, "Note: %s\n", strings.ReplaceAll(termSafe(meta.Note, true), "\n", "\n      "))
	}
	if out == "-" {
		_, err = decrypt(e.stdout)
		return err
	}
	dest := out
	if dest == "" {
		name := safeFileName(meta.Name)
		if name == "" {
			name = "hush-download.bin"
			outf(e.stderr, "hush-cli: the file name \"%s\" is unsafe; saving as %s\n", termSafe(meta.Name, false), name)
		} else if name != meta.Name {
			outf(e.stderr, "hush-cli: the file name \"%s\" was changed to \"%s\" for safety\n", termSafe(meta.Name, false), name)
		}
		dest = name
	}
	final, err := sv.save(dest, decrypt)
	var we *diskWriteErr
	if errors.As(err, &we) {
		return usageErr("open: writing %s failed: %v.%s", termSafe(dest, false), we.err, sv.lostNote())
	}
	if err != nil {
		return err
	}
	outf(e.stderr, "Saved %s (%s)\n", termSafe(final, false), humanBytes(meta.Size))
	return nil
}

type saveMode int

const (
	saveUnique    saveMode = iota // sender's name: never replace, pick "name (1).ext"
	saveExclusive                 // explicit -o: never replace, fail if it exists
	saveOverwrite                 // explicit -o with --force
)

// saver writes a decrypted secret to disk. It goes through a temp file in the
// destination directory, so a failed or unauthentic download never leaves a
// partial file. Once the data is complete it is never thrown away: the
// secret may be one-time and already destroyed on the server.
type saver struct {
	mode    saveMode
	id      string // secret ID, names the fallback file
	stderr  io.Writer
	oneTime bool          // the secret was one-time (destroyed by opening it)
	pre     *preparedTemp // temp file created before opening, if any
	fs      *fileOps      // nil: the real file system calls
}

// lostNote tells the user, after a failed save, whether the secret is gone.
func (sv saver) lostNote() string {
	if sv.oneTime {
		return " The one-time secret has been destroyed on the server and was not saved."
	}
	return " The secret was not destroyed: open the link again (until it expires)."
}

// preparedTemp is a temp file created in the destination directory before
// the secret is opened.
type preparedTemp struct {
	f    *os.File
	dir  string
	used bool
}

func prepareTemp(dir string) (*preparedTemp, error) {
	f, err := os.CreateTemp(dir, ".hush-*.part")
	if err != nil {
		return nil, err
	}
	return &preparedTemp{f: f, dir: filepath.Clean(dir)}, nil
}

// take hands out the prepared file for a save into dir (once).
func (p *preparedTemp) take(dir string) *os.File {
	if p == nil || p.used || filepath.Clean(dir) != p.dir {
		return nil
	}
	p.used = true
	return p.f
}

// discard removes the prepared file if no save used it.
func (p *preparedTemp) discard() {
	if p == nil || p.used {
		return
	}
	p.used = true
	_ = p.f.Close()           // empty and unused
	_ = os.Remove(p.f.Name()) // best effort: an empty .hush-*.part file
}

// diskWriteErr: writing the decrypted data to disk failed (disk full,
// I/O error), as opposed to a failed download or decryption.
type diskWriteErr struct{ err error }

func (e *diskWriteErr) Error() string { return e.err.Error() }
func (e *diskWriteErr) Unwrap() error { return e.err }

// trackWriter remembers the first write error.
type trackWriter struct {
	w   io.Writer
	err error
}

func (t *trackWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err != nil && t.err == nil {
		t.err = err
	}
	return n, err
}

// fileOps are the file system calls tests replace (through env.files) to
// simulate filesystems without hard links, failing writes and races.
type fileOps struct {
	link       func(oldname, newname string) error
	createTemp func(dir, pattern string) (*os.File, error)
	// tmpWriter wraps the temp file's writes (tests simulate a full disk).
	tmpWriter  func(f *os.File) io.Writer
	createExcl func(name string) (*os.File, error)
	// openKeyOut creates a new key file: never replacing anything (O_EXCL,
	// which also refuses a symlink in its place) and private from the start.
	openKeyOut func(path string) (*os.File, error)
	rename     func(oldpath, newpath string) error
}

var realFiles = fileOps{
	link:       os.Link,
	createTemp: os.CreateTemp,
	tmpWriter:  func(f *os.File) io.Writer { return f },
	createExcl: func(name string) (*os.File, error) {
		return os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the user's chosen output path (or a sanitized sender name in the working directory); creating it is the point
	},
	openKeyOut: func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the user names their own key file
	},
	rename: os.Rename,
}

// orReal is f, or the real file system calls if f is nil.
func (f *fileOps) orReal() *fileOps {
	if f == nil {
		return &realFiles
	}
	return f
}

const maxNameBytes = 255

func (sv saver) save(dest string, fill func(io.Writer) (int64, error)) (string, error) {
	dir := filepath.Dir(dest)
	tmp := sv.pre.take(dir)
	if tmp == nil {
		var err error
		if tmp, err = sv.fs.orReal().createTemp(dir, ".hush-*.part"); err != nil {
			return "", usageErr("open: cannot write to %s: %v.%s", termSafe(dir, false), unwrapPathError(err), sv.lostNote())
		}
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName) // best effort: a leftover .hush-*.part file holds only what was already written
		}
	}()
	tw := &trackWriter{w: sv.fs.orReal().tmpWriter(tmp)}
	if _, err := fill(tw); err != nil {
		_ = tmp.Close() // the fill error is the one to report
		if tw.err != nil {
			return "", &diskWriteErr{unwrapPathError(tw.err)}
		}
		return "", err // incomplete or unauthentic: discard
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() // the sync error is the one to report
		return "", &diskWriteErr{unwrapPathError(err)}
	}
	if err := tmp.Close(); err != nil {
		return "", &diskWriteErr{unwrapPathError(err)}
	}

	var placeErr error
	switch sv.mode {
	case saveOverwrite:
		if placeErr = os.Rename(tmpName, dest); placeErr == nil {
			return dest, nil
		}
	case saveExclusive:
		// The -o check before opening is racy; this is the atomic one.
		if placeErr = sv.place(tmpName, dest); placeErr == nil {
			return dest, nil
		}
		if errors.Is(placeErr, os.ErrExist) {
			placeErr = fmt.Errorf("it was created by someone else while the secret was downloading")
		}
	default:
		for i := 0; i < 1000; i++ {
			cand := candidateName(dest, i)
			if placeErr = sv.place(tmpName, cand); placeErr == nil {
				return cand, nil
			} else if !errors.Is(placeErr, os.ErrExist) {
				break
			}
		}
		if errors.Is(placeErr, os.ErrExist) {
			placeErr = errors.New("no free file name")
		}
	}
	keep = true
	return "", sv.rescue(tmpName, dest, placeErr)
}

// place puts the finished temp file at name without ever replacing an
// existing file: a hard link if the filesystem has them, else an exclusive
// create and a copy.
func (sv saver) place(tmpName, name string) error {
	fs := sv.fs.orReal()
	err := fs.link(tmpName, name)
	if err == nil || errors.Is(err, os.ErrExist) {
		return err
	}
	f, cerr := fs.createExcl(name)
	if cerr != nil {
		if errors.Is(cerr, os.ErrExist) {
			return cerr
		}
		return fmt.Errorf("%w; %w", unwrapPathError(err), unwrapPathError(cerr))
	}
	src, err := os.Open(tmpName) //nolint:gosec // G304: our own temp file from os.CreateTemp
	if err == nil {
		_, err = io.Copy(f, src)
		_ = src.Close() // read-only: the copy error is what counts
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(name) // best effort: our own partial copy; the copy error is reported
		return err
	}
	return nil
}

func unwrapPathError(err error) error {
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// rescue keeps the decrypted data when it could not be saved under its name
// and tells the user where it is.
func (sv saver) rescue(tmpName, dest string, cause error) error {
	kept := tmpName
	if sv.id != "" {
		alt := filepath.Join(filepath.Dir(dest), "hush-"+sv.id+".part")
		if _, err := os.Lstat(alt); errors.Is(err, os.ErrNotExist) && os.Rename(tmpName, alt) == nil {
			kept = alt
		}
	}
	return usageErr("open: could not save %s: %v. The decrypted data was kept in %s; rename it yourself (the secret may not open again)", termSafe(dest, false), cause, termSafe(kept, false))
}

// candidateName is dest for i == 0, else "stem (i).ext", with the stem
// shortened (on a UTF-8 boundary) so the name stays within 255 bytes.
func candidateName(dest string, i int) string {
	if i == 0 {
		return dest
	}
	dir, base := filepath.Split(dest)
	ext := filepath.Ext(base)
	if len(ext) > maxNameBytes/2 {
		ext = ""
	}
	stem := strings.TrimSuffix(base, ext)
	suffix := fmt.Sprintf(" (%d)", i)
	if over := len(stem) + len(suffix) + len(ext) - maxNameBytes; over > 0 {
		cut := len(stem) - over
		if cut < 0 {
			cut = 0
		}
		for cut > 0 && !utf8.RuneStart(stem[cut]) {
			cut--
		}
		stem = stem[:cut]
	}
	return dir + stem + suffix + ext
}

// openErrorMessage maps the server's answers for a secret that cannot be
// opened (from the status lookup or from open itself) to the CLI's
// messages; nil if err is not one of them.
func openErrorMessage(err error) error {
	var ae *apiError
	if !errors.As(err, &ae) {
		return nil
	}
	switch {
	case ae.Status == http.StatusNotFound || ae.Code == "not_found":
		return serverErr("open: secret not found — it may have expired or already been viewed")
	case ae.Code == "not_ready":
		return serverErr("open: the file for this secret is still being uploaded; try again shortly")
	case ae.Code == "unauthorized" || ae.Code == "recipient_required":
		return cryptoErr("open: this secret requires signing in; open the link in a browser (%s)", termSafe(ae.Code, false))
	case ae.Code == "not_recipient":
		return cryptoErr("open: this secret is restricted to a different recipient (%s)", termSafe(ae.Code, false))
	}
	return nil
}

// The real terminal checks; tests inject fakes through env.isTTY and
// env.prompt (a real terminal cannot be faked portably).
var (
	stdinIsTTY = func(r io.Reader) bool {
		f, ok := r.(*os.File)
		return ok && ttyIsTerminal(f)
	}
	promptPassword = func(r io.Reader, w io.Writer) (string, error) {
		f, ok := r.(*os.File)
		if !ok {
			return "", errors.New("a password prompt needs a terminal")
		}
		return ttyReadPassword(f, w)
	}
)

// passwordAfterOpen gets the password once the secret has been opened (the
// server hides password protection): --password-stdin, HUSH_PASSWORD, or a
// prompt on a terminal.
func passwordAfterOpen(e env, pwStdin bool) (string, error) {
	if pwStdin {
		return readPasswordLine(e.stdin)
	}
	if p := e.getenv("HUSH_PASSWORD"); p != "" {
		return p, nil
	}
	if e.stdinIsTTY() {
		p, err := e.promptPassword()
		if err != nil {
			return "", usageErr("open: reading the password failed (%v); it was opened on the server (if one-time, it is now destroyed)", err)
		}
		if p == "" {
			return "", usageErr("open: the password is empty; it was opened on the server (if one-time, it is now destroyed)")
		}
		return p, nil
	}
	return "", usageErr("open: the secret was password protected and no password was given; it was opened on the server (if one-time, it is now destroyed)")
}
