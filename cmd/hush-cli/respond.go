package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

var (
	fingerprintRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// legacyFingerprintRe: links from before the post-quantum upgrade.
	legacyFingerprintRe = regexp.MustCompile(`^[0-9a-f]{32}(\.|$)`)
)

type requestLinkParts struct {
	base     string // scheme://host[/prefix]
	id       string
	fp       string
	labelKey []byte
}

// parseRequestLink accepts {base}/r/{id}#{fp}.{labelKey}. A link without
// the label key is refused (like the web app): nothing the server says about
// the request could be trusted. Errors never repeat the fragment.
func parseRequestLink(raw string) (requestLinkParts, error) {
	const cmd = "respond"
	u, err := url.Parse(hushcrypto.TrimASCIISpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return requestLinkParts{}, usageErr("%s: %s is not a Hush request link (https://…/r/ID#FINGERPRINT.KEY)", cmd, redactURL(raw))
	}
	if u.User != nil {
		return requestLinkParts{}, usageErr("%s: %s contains a user name or password; Hush links never do", cmd, redactURL(raw))
	}
	p := u.EscapedPath()
	i := strings.LastIndex(p, "/r/")
	if i < 0 {
		if strings.Contains(p, "/s/") {
			return requestLinkParts{}, usageErr("%s: this is a secret link, not a request link; open it with \"hush-cli open\"", cmd)
		}
		return requestLinkParts{}, usageErr("%s: %s is not a Hush request link (https://…/r/ID#FINGERPRINT.KEY)", cmd, redactURL(raw))
	}
	id := strings.TrimSuffix(p[i+3:], "/")
	if !secretIDRe.MatchString(id) {
		return requestLinkParts{}, usageErr("%s: the link has an invalid request ID", cmd)
	}
	l := requestLinkParts{base: u.Scheme + "://" + u.Host + p[:i], id: id}
	frag := u.Fragment
	if legacyFingerprintRe.MatchString(frag) {
		return l, usageErr("%s: this link is from an older Hush version and can no longer be answered; ask the requester for a new link", cmd)
	}
	fp, key, hasKey := strings.Cut(frag, ".")
	if !fingerprintRe.MatchString(fp) {
		return l, usageErr("%s: the link lacks the requester's key fingerprint (the part after '#'); ask the requester to send the whole link", cmd)
	}
	l.fp = fp
	if !hasKey || key == "" {
		return l, usageErr("%s: the link is incomplete: it lacks the label key (the part after the '.'); ask the requester to send the whole link", cmd)
	}
	lk, err := hushcrypto.DecodeB64Strict(key)
	if err != nil || len(lk) != hushcrypto.LinkKeySize || strings.Contains(key, ".") {
		return l, usageErr("%s: the link's label key is damaged; ask the requester to send the whole link", cmd)
	}
	l.labelKey = lk
	return l, nil
}

type respondBody struct {
	Ciphertext         string `json:"ciphertext"`
	EphemeralPublicKey string `json:"ephemeralPublicKey"`
	KeyVersion         int    `json:"keyVersion"`
	HasFile            bool   `json:"hasFile"`
	FileSize           int64  `json:"fileSize"`
}

type respondResp struct {
	SecretID    string  `json:"secretId"`
	UploadToken *string `json:"uploadToken"`
}

// sealedReply is an encrypted reply kept in memory for one --retry: a retry
// must send the very same ciphertext and key material.
type sealedReply struct {
	body    respondBody
	auth    map[string]string // X-Reply-Token
	file    *os.File
	meta    hushcrypto.FilePayload
	keys    hushcrypto.Keys
	encSize int64
}

func cmdRespond(ctx context.Context, args []string, e env) error {
	const cmd = "respond"
	fs := flagSet(cmd)
	apiF := fs.String("api", "", "")
	tokenF := fs.String("api-token", "", "")
	cfgF := fs.String("config", "", "")
	fileF := fs.String("file", "", "")
	retryF := fs.Bool("retry", false, "")
	toF := addTimeoutFlags(fs)
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	var rawLink string
	switch {
	case len(pos) == 1 && pos[0] == "-":
		if rawLink, err = readLine(e.stdin, 8192); err != nil {
			return usageErr("%s: reading the link from stdin: %v", cmd, err)
		}
		if strings.TrimSpace(rawLink) == "" {
			return usageErr("%s: no link on stdin", cmd)
		}
	case len(pos) == 1:
		rawLink = pos[0]
		if strings.Contains(rawLink, "#") {
			outln(e.stderr, "hush-cli: warning: the link on the command line (with its label key) is visible to other local users and in shell history; prefer \"respond -\" with the link on stdin, or HUSH_LINK")
		}
	case len(pos) == 0 && e.getenv("HUSH_LINK") != "":
		rawLink = e.getenv("HUSH_LINK")
	default:
		return usageErr("%s: expected exactly one request link (or \"-\" to read it from stdin, or HUSH_LINK)", cmd)
	}
	link, err := parseRequestLink(rawLink)
	if err != nil {
		return err
	}
	to, err := toF.resolve(e)
	if err != nil {
		return err
	}
	var file *os.File
	if *fileF != "" {
		if file, err = os.Open(*fileF); err != nil { //nolint:gosec // G304: the user names the file to send
			return usageErr("%s: %v", cmd, err)
		}
		defer func() { _ = file.Close() }()
		if st, serr := file.Stat(); serr != nil || !st.Mode().IsRegular() {
			return usageErr("%s: %s is not a regular file", cmd, termSafe(*fileF, false))
		}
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
	var sc serverConfig
	if cerr := c.call(ctx, request{method: http.MethodGet, path: "/api/config", retry: true}, &sc); cerr != nil {
		return asCLI(cerr)
	}
	if sc.Features.ReadOnly {
		return usageErr("%s: this server is read-only and cannot take replies", cmd)
	}
	if file != nil && !sc.Features.Files {
		return usageErr("%s: this server does not accept files", cmd)
	}

	// Fetching the request is a read: retried like other lookups.
	pr, pub, err := fetchVerifiedRequest(ctx, c, link)
	if err != nil {
		return err
	}
	label, note, err := openRequestTexts(pr, link.labelKey)
	if err != nil {
		return err
	}
	showRequest(e, pr, label, note)

	r, err := sealReply(e, sc, link, pub, *pr.KeyVersion, file, *fileF)
	if err != nil {
		return err
	}
	err = postReply(ctx, c, link.id, r, e.stderr)
	if err == nil {
		outln(e.stderr, "Reply sent. Only the requester can open it.")
		return nil
	}
	if !*retryF || !unknownOutcome(err) {
		return replyError(err, *retryF)
	}
	// One manual retry, only if the request is provably still open: then the
	// first attempt did not fulfil it (fulfilment is atomic on the server).
	again, gerr := getPublicRequest(ctx, c, link.id, link.labelKey)
	switch {
	case gerr != nil:
		return serverErr("%s: %v. Checking the request failed too (%v), so nothing was resent; ask the requester whether the reply arrived", cmd, err, gerr)
	case again.Status == "fulfilled":
		return serverErr("%s: %v. The request has been answered since, most likely by this reply (it can't be confirmed); nothing was resent", cmd, err)
	case again.Status == "fulfilling":
		return serverErr("%s: %v. A reply with a file was registered since, most likely this one, but its file cannot be sent without the upload token that was lost. Nothing was resent; the request reopens if the file never arrives (after about an hour, depending on the server), then run respond again", cmd, err)
	case again.Status != "open":
		return &cliError{exitClosed, fmt.Sprintf("%s: %v. The request is now %s; nothing was resent", cmd, err, termSafe(again.Status, false))}
	}
	outln(e.stderr, "hush-cli: the request is still open; sending the same encrypted reply once more")
	if file != nil {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return usageErr("%s: %v", cmd, err)
		}
	}
	if err := postReply(ctx, c, link.id, r, e.stderr); err != nil {
		return replyError(err, true)
	}
	outln(e.stderr, "Reply sent. Only the requester can open it.")
	return nil
}

// fetchVerifiedRequest loads the request and pins its public key to the
// link's fingerprint (all 256 bits, constant time).
func fetchVerifiedRequest(ctx context.Context, c *client, link requestLinkParts) (publicRequest, []byte, error) {
	const cmd = "respond"
	pr, err := getPublicRequest(ctx, c, link.id, link.labelKey)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			// The server answers the same for an unknown request and for a
			// reply token that doesn't match (a damaged label key).
			return pr, nil, &cliError{exitClosed, cmd + ": request not found — it may have expired or been revoked, or the link is damaged; ask the requester for the whole link"}
		}
		return pr, nil, asCLI(err)
	}
	// The ID must be the one the link names: an answer for another request
	// is tampering.
	if pr.ID != link.id {
		return pr, nil, cryptoErr("%s: the server answered for a different request; refusing to reply", cmd)
	}
	switch pr.Status {
	case "open":
	case "fulfilled":
		return pr, nil, &cliError{exitClosed, cmd + ": this request has already been answered"}
	case "fulfilling":
		return pr, nil, &cliError{exitClosed, cmd + ": a reply to this request is still being uploaded, so it takes no other reply. If that upload never completes, the request reopens (after about an hour, depending on the server) and this link works again"}
	case "cancelled":
		return pr, nil, &cliError{exitClosed, cmd + ": the requester revoked this request"}
	case "expired":
		return pr, nil, &cliError{exitClosed, cmd + ": this request has expired; ask the requester for a new link"}
	default:
		return pr, nil, serverErr("%s: the server reported an unknown status %q", cmd, termSafe(pr.Status, false))
	}
	pub, err := hushcrypto.DecodeB64Strict(pr.PublicKey)
	if err != nil || !hushcrypto.FingerprintsMatch(hushcrypto.Fingerprint(pub), link.fp) {
		return pr, nil, cryptoErr("%s: refusing to reply: the request's key does not match the fingerprint in the link. The requester may have replaced their key, or the server is tampering; ask the requester for a new link", cmd)
	}
	if _, err := hushcrypto.ParseRequestPublicKey(pub); err != nil {
		return pr, nil, cryptoErr("%s: refusing to reply: %v", cmd, err)
	}
	if pr.KeyVersion == nil || *pr.KeyVersion < 1 {
		return pr, nil, serverErr("%s: the server did not report the request's key version; it may be too old for this hush-cli", cmd)
	}
	return pr, pub, nil
}

// openRequestTexts decrypts the label and note with the link's label key and
// checks their binding (openSealedRequestTexts): a label or note the server
// swapped, dropped or added fails here, and nothing is shown.
func openRequestTexts(pr publicRequest, labelKey []byte) (label, note string, err error) {
	label, note, err = openSealedRequestTexts(pr.Label, pr.Note, labelKey)
	if err != nil {
		return "", "", cryptoErr("respond: refusing to reply: the request's label or note does not decrypt with the key in the link. The link may be incomplete, or the server changed the text; ask the requester for a new link")
	}
	return label, note, nil
}

// showRequest prints who asks and what for, on stderr and terminal-safe.
func showRequest(e env, pr publicRequest, label, note string) {
	indent := func(s string) string { return strings.ReplaceAll(termSafe(s, true), "\n", "\n       ") }
	if pr.RequestedBy != nil && *pr.RequestedBy != "" {
		outf(e.stderr, "Request from %s\n", termSafe(*pr.RequestedBy, false))
	} else {
		outln(e.stderr, "Request from an unverified requester (not signed in): make sure you know who sent you the link.")
	}
	if label == "" {
		outln(e.stderr, "Label: (none)")
	} else {
		outf(e.stderr, "Label: %s\n", indent(label))
	}
	if note != "" {
		outf(e.stderr, "Note:  %s\n", indent(note))
	}
}

// sealReply reads the reply (text from stdin, or a file) and encrypts it to
// the request's key: CreateResponseKey gives the reply's link key and the key
// material the requester needs. The payload carries the reply MAC under the
// link's label key (§1.4 "Reply authorisation"), which the requester checks.
func sealReply(e env, sc serverConfig, link requestLinkParts, pub []byte, keyVersion int, file *os.File, fileName string) (*sealedReply, error) {
	const cmd = "respond"
	id := link.id
	linkKey, material, err := hushcrypto.CreateResponseKey(nil, id, pub)
	if err != nil {
		return nil, cryptoErr("%s: %v", cmd, err)
	}
	macBytes, err := hushcrypto.ReplyMAC(link.labelKey, id, material)
	if err != nil {
		return nil, cryptoErr("%s: %v", cmd, err)
	}
	mac := hushcrypto.B64.EncodeToString(macBytes)
	auth, err := replyTokenHeader(link.labelKey)
	if err != nil {
		return nil, cryptoErr("%s: %v", cmd, err)
	}
	r := &sealedReply{file: file, auth: auth}
	var payload []byte
	// A reply has the caller's limit, as any secret: /api/config's
	// maxSecretBytes for this caller (the anonymous limit unless an API
	// token is set).
	maxEnv := sc.Limits.MaxSecretBytes
	if file == nil {
		limit := maxEnv
		if limit <= 0 {
			limit = 1 << 20
		}
		if e.stdinIsTTY() {
			outln(e.stderr, "Type the reply, then press Ctrl-D on a new line:")
		}
		text, rerr := io.ReadAll(io.LimitReader(e.stdin, limit+1))
		if rerr != nil {
			return nil, usageErr("%s: reading stdin: %v", cmd, rerr)
		}
		switch {
		case len(text) == 0:
			return nil, usageErr("%s: nothing to send on stdin (or use --file)", cmd)
		case int64(len(text)) > limit:
			return nil, usageErr("%s: the reply is larger than this server allows (%d bytes)", cmd, limit)
		case !utf8.Valid(text):
			return nil, usageErr("%s: stdin is not UTF-8 text; use --file for binary data", cmd)
		}
		if payload, err = (hushcrypto.TextPayload{Text: string(text), ReplyMAC: mac}).Marshal(); err != nil {
			return nil, usageErr("%s: %v", cmd, err)
		}
	} else {
		st, serr := file.Stat()
		if serr != nil {
			return nil, usageErr("%s: %v", cmd, serr)
		}
		r.meta = hushcrypto.FilePayload{
			Name: filepath.Base(fileName), Mime: mimeType(fileName), Size: st.Size(),
			ChunkSize: hushcrypto.DefaultChunkSize, Nonce: hushcrypto.NewFileNonce(), ReplyMAC: mac,
		}
		r.encSize = hushcrypto.EncryptedSize(r.meta.Size, r.meta.ChunkSize)
		if sc.Limits.MaxFileBytes > 0 && r.encSize > sc.Limits.MaxFileBytes {
			return nil, usageErr("%s: %s is too large: %s encrypted, this server allows %s", cmd, termSafe(fileName, false), humanBytes(r.encSize), humanBytes(sc.Limits.MaxFileBytes))
		}
		if payload, err = r.meta.Marshal(); err != nil {
			return nil, usageErr("%s: %v", cmd, err)
		}
	}
	envlp, keys, err := hushcrypto.SealEnvelope(payload, linkKey, "")
	if err != nil {
		return nil, err
	}
	if maxEnv > 0 && int64(len(envlp)) > maxEnv {
		return nil, usageErr("%s: the reply is too large: %d bytes encrypted, this server allows %d", cmd, len(envlp), maxEnv)
	}
	r.keys = keys
	r.body = respondBody{
		Ciphertext: hushcrypto.B64.EncodeToString(envlp), EphemeralPublicKey: hushcrypto.B64.EncodeToString(material),
		// The key version of the fetch that supplied the key we encrypted to.
		KeyVersion: keyVersion, HasFile: file != nil, FileSize: r.encSize,
	}
	return r, nil
}

// errUploadFailed marks a reply whose record exists but whose file did not
// arrive (not an unknown outcome: the POST itself succeeded). withdrawn: the
// unfinished reply was deleted again, so the request is open.
type errUploadFailed struct {
	err       error
	withdrawn bool
}

func (e *errUploadFailed) Error() string { return e.err.Error() }
func (e *errUploadFailed) Unwrap() error { return e.err }

// postReply sends the reply once (never retried automatically), then the
// file, if any.
func postReply(ctx context.Context, c *client, id string, r *sealedReply, log io.Writer) error {
	var res respondResp
	if err := c.call(ctx, request{method: http.MethodPost, path: requestPath(id, "/response"), headers: r.auth, json: r.body}, &res); err != nil {
		return err
	}
	if r.file == nil {
		return nil
	}
	if res.UploadToken == nil || !secretIDRe.MatchString(res.SecretID) {
		return &errUploadFailed{err: serverErr("the server did not return an upload token for the file")}
	}
	if err := upload(ctx, c, res.SecretID, *res.UploadToken, r.file, r.meta, r.keys, r.encSize, log); err != nil {
		// Withdraw the unfinished reply (as the web app's "Start over"): the
		// request reopens at once instead of after the upload window.
		return &errUploadFailed{err: err, withdrawn: discardPending(ctx, c, res.SecretID, *res.UploadToken)}
	}
	return nil
}

// unknownOutcome: the server may or may not have stored the reply (a lost
// connection, a timeout, a gateway error or 503 outcome_unknown). 4xx
// answers are definite: nothing was stored.
func unknownOutcome(err error) bool {
	var uf *errUploadFailed
	if errors.As(err, &uf) || errors.Is(err, context.Canceled) {
		return false
	}
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status >= 500
	}
	return true
}

func replyError(err error, triedRetry bool) error {
	const cmd = "respond"
	var ae *apiError
	var uf *errUploadFailed
	switch {
	case errors.As(err, &uf) && uf.withdrawn:
		cause := uf.err
		if errors.Is(cause, context.Canceled) {
			cause = errors.New("interrupted")
		}
		return withNote(serverErr("%s: the reply's file did not arrive: %v", cmd, cause),
			" The unfinished reply was withdrawn, so the request is open again: run respond again with the same link.")
	case errors.As(err, &uf):
		return serverErr("%s: the reply was registered, but its file did not arrive: %v. The requester cannot open it yet; the request reopens if the file never arrives (after about an hour, depending on the server), then run respond again with the same link", cmd, uf.err)
	case errors.As(err, &ae) && (ae.Code == "key_changed" || ae.Status == http.StatusPreconditionFailed):
		return &cliError{exitClosed, cmd + ": the requester replaced their key after you opened the link (412 key_changed), so the reply was not accepted. Nothing was sent; ask them for the new link"}
	case errors.As(err, &ae) && ae.Status == http.StatusConflict:
		return &cliError{exitClosed, fmt.Sprintf("%s: the request was answered or closed in the meantime (%v); your reply was not stored", cmd, ae)}
	case errors.Is(err, context.Canceled):
		return serverErr("%s: interrupted while sending; the reply may or may not have arrived. Ask the requester (\"hush-cli request status\" shows it)", cmd)
	case unknownOutcome(err):
		if triedRetry {
			return serverErr("%s: %v. The reply may or may not have arrived, and it was not resent; ask the requester whether it arrived", cmd, err)
		}
		return serverErr("%s: %v. The reply may or may not have arrived; nothing is resent automatically. If the requester still sees the request as open, run respond again (with --retry, hush-cli checks the request itself and resends the same encrypted reply once)", cmd, err)
	}
	return asCLI(err)
}
