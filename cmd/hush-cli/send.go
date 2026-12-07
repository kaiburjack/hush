package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
	"github.com/HBTGmbH/hush/internal/passgen"
)

type sendOpts struct {
	url, api, token string
	expiresIn       int64
	oneTime         bool
	file, note      string
	password        string
	separateKey     bool
	recipient       string
	receipt         *bool
	generate        *passgen.Options // --generate: the secret is a new password
}

func cmdSend(ctx context.Context, args []string, e env) error {
	fs := flagSet("send")
	urlF := fs.String("url", "", "")
	apiF := fs.String("api", "", "")
	tokenF := fs.String("api-token", "", "")
	expF := fs.String("expiration", "", "")
	oneTimeF := fs.Bool("one-time", true, "")
	fileF := fs.String("file", "", "")
	noteF := fs.String("note", "", "")
	noteFileF := fs.String("note-file", "", "")
	pwStdin := fs.Bool("password-stdin", false, "")
	sepF := fs.Bool("separate-key", false, "")
	recipF := fs.String("recipient", "", "")
	receiptF := fs.Bool("receipt", true, "")
	cfgF := fs.String("config", "", "")
	genF := addGenerateFlags(fs)
	toF := addTimeoutFlags(fs)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("send: unexpected argument %q (use --file to send a file)", pos[0])
	}
	gen, err := genF.options(fs)
	if err != nil {
		return err
	}
	if gen != nil {
		switch {
		case *fileF != "":
			return usageErr("send: --generate makes a text secret; it cannot be combined with --file")
		case *pwStdin:
			return usageErr("send: --generate does not read stdin, so --password-stdin can't be used; use HUSH_PASSWORD for a link password")
		}
	}
	to, err := toF.resolve(e)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgF, flagWasSet(fs, "config"), e)
	if err != nil {
		return err
	}

	o := sendOpts{
		url:         pick(*urlF, e.getenv("HUSH_URL"), cfg.URL),
		api:         pick(*apiF, e.getenv("HUSH_API"), cfg.API),
		file:        *fileF,
		note:        *noteF,
		separateKey: *sepF,
		recipient:   strings.TrimSpace(*recipF),
		generate:    gen,
	}
	if o.url == "" && o.api == "" {
		return usageErr("send: --url is required (or set HUSH_URL or url in the config file)")
	}
	if o.note != "" {
		outln(e.stderr, "hush-cli: warning: --note on the command line is visible to other local users and in shell history; prefer --note-file PATH, or --note-file - with the note on stdin")
	}
	if (o.note != "" || *noteFileF != "") && o.file == "" {
		return usageErr("send: --note only applies to --file (so does --note-file)")
	}
	if *noteFileF != "" {
		switch {
		case o.note != "":
			return usageErr("send: use either --note or --note-file")
		case *noteFileF == "-" && *pwStdin:
			return usageErr("send: --note-file - and --password-stdin both read stdin; use HUSH_PASSWORD for the password")
		}
		if o.note, err = readNoteFile(*noteFileF, e.stdin); err != nil {
			return err
		}
	}
	if flagWasSet(fs, "receipt") {
		o.receipt = receiptF
	}

	// One-time: flag > env > file > server default.
	var oneTimeSet *bool
	switch {
	case flagWasSet(fs, "one-time"):
		oneTimeSet = oneTimeF
	case e.getenv("HUSH_ONE_TIME") != "":
		b, perr := parseBool("HUSH_ONE_TIME", e.getenv("HUSH_ONE_TIME"))
		if perr != nil {
			return perr
		}
		oneTimeSet = &b
	case cfg.OneTime != nil:
		oneTimeSet = cfg.OneTime
	}
	expStr := pick(*expF, e.getenv("HUSH_EXPIRATION"), cfg.Expiration)
	if expStr != "" {
		if o.expiresIn, err = parseExpiration(expStr); err != nil {
			return err
		}
	}

	// Password, read before stdin is consumed for the secret.
	if *pwStdin {
		if o.file == "" {
			return usageErr("send: --password-stdin needs --file (stdin holds the secret); use HUSH_PASSWORD instead")
		}
		if o.password, err = readPasswordLine(e.stdin); err != nil {
			return err
		}
	} else {
		o.password = e.getenv("HUSH_PASSWORD")
	}

	// A token from the environment or config file only goes to the server it
	// was configured for, never to whatever --url names.
	o.token = chooseToken(e, cfg, *tokenF, pick(o.api, o.url))
	c, err := newClient(pick(o.api, o.url), o.token)
	if err != nil {
		return err
	}
	c.setTimeouts(to)
	c.clk = e.clock()
	var sc serverConfig
	if err := c.call(ctx, request{method: http.MethodGet, path: "/api/config", retry: true}, &sc); err != nil {
		return asCLI(err)
	}
	if o.url == "" {
		o.url = c.base
		if sc.LinksURL != nil && *sc.LinksURL != "" {
			o.url = *sc.LinksURL
		}
	}
	if err := checkLinksURL("send", o.url); err != nil {
		return err
	}
	if err := applyPolicy(&o, sc, expStr != "", oneTimeSet); err != nil {
		return err
	}
	if o.recipient != "" {
		if !sc.Features.RestrictedRecipients {
			return usageErr("send: this server does not support restricted recipients")
		}
		if o.token == "" {
			return usageErr("send: --recipient needs an API token (--api-token or HUSH_API_TOKEN)")
		}
		t := true
		o.receipt = &t // needed to delete the secret again if the server ignores the recipient
	}
	return send(ctx, c, sc, o, e)
}

// applyPolicy checks expiry and one-time against the server's limits before
// anything is encrypted or uploaded.
func applyPolicy(o *sendOpts, sc serverConfig, expExplicit bool, oneTime *bool) error {
	minExp := int64(60)
	if p := sc.Policy; p != nil {
		if p.MinExpiry > 0 {
			minExp = p.MinExpiry
		}
		if p.ForceExpiry != nil && *p.ForceExpiry > 0 {
			if expExplicit && o.expiresIn != *p.ForceExpiry {
				return usageErr("send: this server requires an expiration of exactly %s", formatSeconds(*p.ForceExpiry))
			}
			o.expiresIn = *p.ForceExpiry
		}
	}
	if o.expiresIn == 0 {
		// Not given: the server's default, as the web form preselects.
		o.expiresIn = sc.Limits.DefaultExpiry
		if o.expiresIn <= 0 {
			o.expiresIn = 3600 // a server that does not say
		}
	}
	allowed := false
	for _, x := range sc.Limits.Expiries {
		allowed = allowed || x == o.expiresIn
	}
	if !allowed && sc.Limits.AllowCustomExpiry && o.expiresIn >= minExp && (sc.Limits.MaxExpiry == 0 || o.expiresIn <= sc.Limits.MaxExpiry) {
		allowed = true
	}
	if !allowed {
		var opts []string
		for _, x := range sc.Limits.Expiries {
			opts = append(opts, formatSeconds(x))
		}
		msg := "send: expiration " + formatSeconds(o.expiresIn) + " is not allowed by this server (allowed: " + strings.Join(opts, ", ")
		if sc.Limits.AllowCustomExpiry {
			msg += fmt.Sprintf(", or anything from %s to %s", formatSeconds(minExp), formatSeconds(sc.Limits.MaxExpiry))
		}
		return usageErr("%s)", msg)
	}

	o.oneTime = true
	if p := sc.Policy; p != nil && p.DefaultOneTime != nil {
		o.oneTime = *p.DefaultOneTime
	}
	if oneTime != nil {
		o.oneTime = *oneTime
	}
	if p := sc.Policy; p != nil && p.ForceOneTime {
		if oneTime != nil && !*oneTime {
			return usageErr("send: this server only allows one-time secrets")
		}
		o.oneTime = true
	}
	if sc.Features.ReadOnly {
		return usageErr("send: this server is read-only; secrets are created elsewhere")
	}
	return nil
}

// readPasswordLine reads one line from stdin without consuming more.
func readPasswordLine(r io.Reader) (string, error) {
	line, err := readLine(r, 4096)
	if err != nil {
		return "", usageErr("reading the password from stdin: %v", err)
	}
	if line == "" {
		return "", usageErr("the password on stdin is empty")
	}
	return line, nil
}

func send(ctx context.Context, c *client, sc serverConfig, o sendOpts, e env) error {
	linkKey := hushcrypto.NewLinkKey()
	var (
		envlp   []byte
		keys    hushcrypto.Keys
		file    *os.File
		meta    hushcrypto.FilePayload
		encSize int64
		err     error
	)
	maxEnv := sc.Limits.MaxSecretBytes
	var gen *generated
	if o.file == "" {
		max := maxEnv
		if max <= 0 {
			max = 1 << 20
		}
		var text []byte
		if o.generate != nil {
			// stdin is never touched (not even checked): it may be shared, as
			// in `while read -r u; do hush-cli send --generate; done < users`,
			// and any probe would either consume a byte, block, or guess.
			if gen, err = newGenerated(*o.generate); err != nil {
				return err
			}
			text = []byte(gen.value)
		} else {
			var rerr error
			text, rerr = io.ReadAll(io.LimitReader(e.stdin, max+1))
			if rerr != nil {
				return usageErr("reading stdin: %v", rerr)
			}
		}
		if len(text) == 0 {
			return usageErr("send: nothing to send on stdin")
		}
		if int64(len(text)) > max {
			return usageErr("send: the secret is larger than this server allows (%d bytes)", max)
		}
		if !utf8.Valid(text) {
			return usageErr("send: stdin is not UTF-8 text; use --file for binary data")
		}
		p, merr := hushcrypto.TextPayload{Text: string(text)}.Marshal()
		if merr != nil {
			return usageErr("send: %v", merr)
		}
		if envlp, keys, err = hushcrypto.SealEnvelope(p, linkKey, o.password); err != nil {
			return err
		}
	} else {
		if !sc.Features.Files {
			return usageErr("send: this server does not accept files")
		}
		file, err = os.Open(o.file)
		if err != nil {
			return usageErr("send: %v", err)
		}
		defer func() { _ = file.Close() }() // read-only
		st, err := file.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return usageErr("send: %s is not a regular file", o.file)
		}
		meta = hushcrypto.FilePayload{
			Name:      filepath.Base(o.file),
			Mime:      mimeType(o.file),
			Size:      st.Size(),
			ChunkSize: hushcrypto.DefaultChunkSize,
			Nonce:     hushcrypto.NewFileNonce(),
			Note:      o.note,
		}
		encSize = hushcrypto.EncryptedSize(meta.Size, meta.ChunkSize)
		if sc.Limits.MaxFileBytes > 0 && encSize > sc.Limits.MaxFileBytes {
			return usageErr("send: %s is too large: %s encrypted, this server allows %s", o.file, humanBytes(encSize), humanBytes(sc.Limits.MaxFileBytes))
		}
		p, err := meta.Marshal()
		if err != nil {
			return usageErr("send: %v", err)
		}
		if envlp, keys, err = hushcrypto.SealEnvelope(p, linkKey, o.password); err != nil {
			return err
		}
	}
	if maxEnv > 0 && int64(len(envlp)) > maxEnv {
		return usageErr("send: the secret is too large: %d bytes encrypted, this server allows %d", len(envlp), maxEnv)
	}

	req := createSecretReq{
		Ciphertext: hushcrypto.B64.EncodeToString(envlp), ExpiresIn: o.expiresIn, OneTime: o.oneTime,
		PasswordProtected: o.password != "", HasFile: file != nil, FileSize: encSize, Receipt: o.receipt,
	}
	if o.recipient != "" {
		req.Recipient = &o.recipient
	}
	var res createSecretResp
	if err := c.call(ctx, request{method: http.MethodPost, path: "/api/secrets", json: req}, &res); err != nil {
		var ae *apiError
		if !errors.As(err, &ae) && !errors.Is(err, context.Canceled) {
			// Not retried: the server may have stored the secret already.
			// Nobody has its key, so it is unreadable, and it expires.
			return serverErr("send: %v. The secret may have been stored anyway (unreadable without the key that was never shown); it will expire", err)
		}
		return asCLI(err)
	}
	if res.ID == "" {
		return serverErr("send: the server did not return a secret ID")
	}

	// A server that doesn't know "recipient" would store an open secret.
	if o.recipient != "" && !res.Restricted {
		revoked := revoke(ctx, c, res.ReceiptToken)
		msg := "send: the server did not confirm the recipient restriction"
		if revoked {
			return serverErr("%s; the secret was deleted again", msg)
		}
		return serverErr("%s and it could not be deleted (secret ID %s): do not share it", msg, res.ID)
	}

	if file != nil {
		if res.UploadToken == nil {
			revoke(ctx, c, res.ReceiptToken)
			return serverErr("send: the server did not return an upload token")
		}
		if err := upload(ctx, c, res.ID, *res.UploadToken, file, meta, keys, encSize, e.stderr); err != nil {
			// Never leave a pending secret behind (its key was never shown,
			// but its reserved bytes count against the server's quota).
			note := " The unfinished secret was deleted; nothing was shared."
			if !discardPending(ctx, c, res.ID, *res.UploadToken) && !revoke(ctx, c, res.ReceiptToken) {
				note = " The unfinished secret could not be deleted; it is unreadable (its key was never shown) and expires."
			}
			return withNote(err, note)
		}
	}

	base := strings.TrimRight(o.url, "/")
	link := base + "/s/" + url.PathEscape(res.ID)
	key := hushcrypto.B64.EncodeToString(linkKey)
	if o.separateKey {
		outf(e.stdout, "%s\n%s\n", link, key)
	} else {
		outf(e.stdout, "%s#%s\n", link, key)
	}
	if gen != nil {
		gen.show(e.stderr)
	}
	if res.ReceiptToken != nil && *res.ReceiptToken != "" {
		outf(e.stderr, "Tracking link (keep private): %s/receipt#%s\n", base, termSafe(*res.ReceiptToken, false))
	}
	return nil
}

// errUploadEnded closes the upload pipe once the request is over.
var errUploadEnded = errors.New("upload finished")

// maxUploadAttempts bounds automatic upload retries (same upload token).
const maxUploadAttempts = 4

// upload streams the encrypted file: constant memory, Content-Length known
// up front. Uploads are safe to repeat with the same token (the server
// accepts one complete file), so transient failures are retried: network
// errors, 429/502/503/504 and 409 upload_in_progress (honouring
// Retry-After). 409 already_uploaded after a retry means an earlier attempt
// arrived: success. The file is re-encrypted for each attempt with the same
// key and nonce, so it must not change in between: every plaintext chunk is
// hashed the first time it is read and checked before it is encrypted
// again (a changed file is never re-encrypted under the same nonce).
func upload(ctx context.Context, c *client, id, token string, f *os.File, meta hushcrypto.FilePayload, keys hushcrypto.Keys, encSize int64, log io.Writer) error {
	st0, err := f.Stat()
	if err != nil {
		return usageErr("upload: %v", err)
	}
	guard := &chunkGuard{chunkSize: meta.ChunkSize}
	for attempt := 1; ; attempt++ {
		if attempt > 1 {
			st, serr := f.Stat()
			if serr != nil || st.Size() != st0.Size() || !st.ModTime().Equal(st0.ModTime()) {
				return usageErr("upload: %s changed since the first attempt; it was not sent again", termSafe(meta.Name, false))
			}
			if _, serr := f.Seek(0, io.SeekStart); serr != nil {
				return usageErr("upload: %v", serr)
			}
		}
		guard.reset(f, meta.Size)
		err := uploadOnce(ctx, c, id, token, guard, meta, keys, encSize)
		if errors.Is(err, errFileChanged) {
			return usageErr("upload: %s changed since the first attempt; it was not sent again", termSafe(meta.Name, false))
		}
		var ae *apiError
		switch {
		case err == nil:
			return nil
		case errors.As(err, &ae) && ae.Code == "already_uploaded" && attempt > 1:
			return nil // an earlier attempt arrived; its answer was lost
		case ctx.Err() != nil || attempt >= maxUploadAttempts || !retryableUpload(err):
			return uploadError(err)
		}
		delay := c.clk.backoff(attempt)
		if ae != nil && ae.RetryAfter >= 0 {
			delay = min(ae.RetryAfter, retryAfterCap)
		}
		outf(log, "hush-cli: the upload failed (%s); retrying in %ds\n", termSafe(err.Error(), false), secondsCeil(delay))
		if serr := c.clk.sleep(ctx, delay); serr != nil {
			return serr
		}
	}
}

// retryableUpload: a failure worth repeating the upload for. Unlike other
// writes, outcome_unknown is too: a repeated upload cannot store the file
// twice (409 already_uploaded if the first one did, which counts as success).
func retryableUpload(err error) bool {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Code == "upload_in_progress" || ae.Code == "outcome_unknown" || retryableStatus(ae)
	}
	var ce *cliError
	if errors.As(err, &ce) {
		return ce.code == exitServer // network, timeouts
	}
	return false
}

// uploadError explains a failed upload.
func uploadError(err error) error {
	var ae *apiError
	if errors.As(err, &ae) {
		switch ae.Code {
		case "too_slow":
			return serverErr("upload: the connection was too slow for this server (it requires a minimum transfer rate); try again on a faster connection (%v)", ae)
		case "already_uploaded":
			return serverErr("upload: the server already has a file for this secret (%v)", ae)
		}
	}
	return asCLI(err)
}

// uploadOnce streams the file once. When the server answers early (for
// example 507 storage_full) the encryptor fails writing to the closed pipe;
// the server's answer is then what counts, not a "file changed" error.
func uploadOnce(ctx context.Context, c *client, id, token string, f io.Reader, meta hushcrypto.FilePayload, keys hushcrypto.Keys, encSize int64) error {
	pr, pw := io.Pipe()
	encErr := make(chan error, 1)
	go func() {
		err := hushcrypto.EncryptStream(pw, f, meta.Size, keys.File, meta.Nonce, meta.ChunkSize)
		_ = pw.CloseWithError(err) // always nil for a pipe
		encErr <- err
	}()
	err := c.call(ctx, request{method: http.MethodPut, path: "/api/secrets/" + url.PathEscape(id) + "/file",
		body: pr, length: encSize, headers: map[string]string{"X-Upload-Token": token}}, nil)
	_ = pr.CloseWithError(errUploadEnded) // always nil for a pipe
	if e := <-encErr; errors.Is(e, errFileChanged) {
		return errFileChanged
	} else if e != nil && !errors.Is(e, errUploadEnded) && !errors.Is(e, io.ErrClosedPipe) {
		// Reading the file failed (it shrank or grew): a local problem,
		// whatever the server said about the cut-off body.
		return usageErr("send: %s changed while it was being sent: %v", termSafe(meta.Name, false), e)
	}
	return err
}

// errFileChanged: a chunk read for a retried upload differs from what an
// earlier attempt encrypted under the same key and nonce.
var errFileChanged = errors.New("the file changed since the first upload attempt")

// chunkGuard feeds the encryptor one plaintext chunk at a time (the
// encryptor reads whole chunks). It remembers the SHA-256 of every chunk
// the first time it is read; on later attempts a chunk is checked against
// it before any of its bytes are handed out, so a changed chunk is never
// encrypted a second time with the same (key, nonce, chunk index).
type chunkGuard struct {
	chunkSize int
	sums      [][sha256.Size]byte
	src       io.Reader
	remaining int64
	idx       int
	buf       []byte
	pending   []byte
}

// reset starts a new pass over src (size bytes), keeping the hashes.
func (g *chunkGuard) reset(src io.Reader, size int64) {
	g.src, g.remaining, g.idx, g.pending = src, size, 0, nil
}

func (g *chunkGuard) Read(p []byte) (int, error) {
	if len(g.pending) == 0 {
		if g.remaining <= 0 {
			return 0, io.EOF
		}
		want := int64(g.chunkSize)
		if g.remaining < want {
			want = g.remaining
		}
		if cap(g.buf) < int(want) {
			g.buf = make([]byte, g.chunkSize)
		}
		chunk := g.buf[:want]
		if _, err := io.ReadFull(g.src, chunk); err != nil {
			return 0, err // short: the encryptor reports the file shrank
		}
		sum := sha256.Sum256(chunk)
		switch {
		case g.idx < len(g.sums) && g.sums[g.idx] != sum:
			return 0, errFileChanged
		case g.idx == len(g.sums):
			g.sums = append(g.sums, sum)
		}
		g.idx++
		g.remaining -= want
		g.pending = chunk
	}
	n := copy(p, g.pending)
	g.pending = g.pending[n:]
	return n, nil
}

// cleanupTimeout bounds a clean-up call made after a failure or Ctrl-C.
const cleanupTimeout = 15 * time.Second

// cleanupCtx survives Ctrl-C (the clean-up is why the CLI is still running)
// but not for long.
func cleanupCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// revoke deletes a just-created secret via its receipt token (best effort).
func revoke(ctx context.Context, c *client, receiptToken *string) bool {
	if receiptToken == nil || *receiptToken == "" {
		return false
	}
	cctx, cancel := cleanupCtx(ctx)
	defer cancel()
	err := c.call(cctx, request{method: http.MethodDelete, path: "/api/receipts",
		headers: map[string]string{"X-Receipt-Token": *receiptToken}}, nil)
	return err == nil
}

// discardPending deletes a file secret whose upload failed, with its upload
// token (DELETE /api/secrets/{id}; no receipt needed). A request reply's
// request reopens. 404 means it is already gone. Best effort.
func discardPending(ctx context.Context, c *client, id, uploadToken string) bool {
	cctx, cancel := cleanupCtx(ctx)
	defer cancel()
	err := c.call(cctx, request{method: http.MethodDelete, path: "/api/secrets/" + url.PathEscape(id),
		headers: map[string]string{"X-Upload-Token": uploadToken}}, nil)
	var ae *apiError
	return err == nil || errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// withNote appends a sentence to an error's message, keeping its exit code.
func withNote(err error, note string) error {
	var ce *cliError
	if errors.As(err, &ce) {
		return &cliError{ce.code, strings.TrimRight(ce.msg, ".") + "." + note}
	}
	if errors.Is(err, context.Canceled) {
		return serverErr("interrupted during the upload.%s", note)
	}
	if errors.As(asCLI(err), &ce) {
		return &cliError{ce.code, ce.msg + "." + note}
	}
	return serverErr("%v.%s", err, note)
}

func mimeType(path string) string {
	t := mime.TypeByExtension(filepath.Ext(path))
	if t == "" {
		return "application/octet-stream"
	}
	if mt, _, err := mime.ParseMediaType(t); err == nil {
		return mt
	}
	return "application/octet-stream"
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// readNoteFile reads a note from a file, or from stdin for "-" (keeping it
// out of ps and shell history). One trailing newline, as editors add, is
// dropped.
func readNoteFile(path string, stdin io.Reader) (string, error) {
	r := stdin
	if path != "-" {
		f, err := os.Open(path) //nolint:gosec // G304: the user names the note file; reading it is the point
		if err != nil {
			return "", usageErr("send: --note-file: %v", err)
		}
		defer func() { _ = f.Close() }() // read-only
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxNoteBytes+1))
	if err != nil {
		return "", usageErr("send: --note-file: %v", err)
	}
	if len(b) > maxNoteBytes {
		return "", usageErr("send: --note-file: the note is larger than %d bytes", maxNoteBytes)
	}
	if !utf8.Valid(b) {
		return "", usageErr("send: --note-file: the note is not UTF-8 text")
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if s == "" {
		return "", usageErr("send: --note-file: the note is empty")
	}
	return s, nil
}

const maxNoteBytes = 64 << 10
