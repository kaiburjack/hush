package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

// Secret requests (docs/DESIGN.md §1.4, §2.4, §4.7): the requester creates a
// hybrid P-256 + ML-KEM-768 key pair, sends the link {base}/r/{id}#{fp}.{labelKey},
// and later recovers the reply's link key with the private half. The private
// state lives in a key file in the browser's v2 export format (reqkey.go).

const requestUsage = `usage: hush-cli request create|status|fetch|revoke|rotate [flags] (see hush-cli --help)`

func cmdRequest(ctx context.Context, args []string, e env) error {
	if len(args) == 0 {
		return usageErr("%s", requestUsage)
	}
	switch args[0] {
	case "create":
		return cmdRequestCreate(ctx, args[1:], e)
	case "status":
		return cmdRequestStatus(ctx, args[1:], e)
	case "fetch":
		return cmdRequestFetch(ctx, args[1:], e)
	case "revoke":
		return cmdRequestRevoke(ctx, args[1:], e)
	case "rotate":
		return cmdRequestRotate(ctx, args[1:], e)
	}
	return usageErr("request: unknown command %q; %s", args[0], requestUsage)
}

// serverFlags are the connection flags every request command shares.
type serverFlags struct {
	url, api, token, cfg *string
	to                   timeoutFlags
	fs                   *flag.FlagSet
}

func addServerFlags(fs *flag.FlagSet) serverFlags {
	return serverFlags{
		url: fs.String("url", "", ""), api: fs.String("api", "", ""), token: fs.String("api-token", "", ""),
		cfg: fs.String("config", "", ""), to: addTimeoutFlags(fs), fs: fs,
	}
}

// requestServer is a connected client plus the public URL used in links
// ("" until linksBase resolves it).
type requestServer struct {
	c       *client
	linkURL string
}

// connect resolves --url/--api like send (flag > env > config file); the key
// file names no server, so one of them is required.
func (f serverFlags) connect(cmd string, e env) (*requestServer, error) {
	to, err := f.to.resolve(e)
	if err != nil {
		return nil, err
	}
	cfg, err := loadConfig(*f.cfg, flagWasSet(f.fs, "config"), e)
	if err != nil {
		return nil, err
	}
	pub := pick(*f.url, e.getenv("HUSH_URL"), cfg.URL)
	api := pick(*f.api, e.getenv("HUSH_API"), cfg.API, pub)
	if api == "" {
		return nil, usageErr("%s: --url is required (or set HUSH_URL or url in the config file)", cmd)
	}
	c, err := newClient(api, chooseToken(e, cfg, *f.token, api))
	if err != nil {
		return nil, err
	}
	c.setTimeouts(to)
	c.clk = e.clock()
	return &requestServer{c: c, linkURL: pub}, nil
}

// linksBase is the public URL for links: --url, else the server's links URL,
// else the API base (as for send).
func (s *requestServer) linksBase(cmd string, sc *serverConfig) (string, error) {
	base := s.linkURL
	if base == "" {
		base = s.c.base
		if sc != nil && sc.LinksURL != nil && *sc.LinksURL != "" {
			base = *sc.LinksURL
		}
	}
	if err := checkLinksURL(cmd, base); err != nil {
		return "", err
	}
	return strings.TrimRight(base, "/"), nil
}

// checkLinksURL checks the public URL links are built on ({base}/s/{id}#key,
// {base}/r/{id}#...): http(s), no credentials, and no query or fragment,
// which would end up in front of the path and make every link dead.
func checkLinksURL(cmd, base string) error {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || strings.ContainsAny(base, "?#") {
		return usageErr("%s: --url %s must be an http(s) URL without credentials, query or fragment", cmd, redactURL(base))
	}
	if termSafe(base, false) != base {
		return serverErr("%s: the links URL %s contains control characters", cmd, redactURL(base))
	}
	return nil
}

func (s *requestServer) config(ctx context.Context) (serverConfig, error) {
	var sc serverConfig
	if err := s.c.call(ctx, request{method: http.MethodGet, path: "/api/config", retry: true}, &sc); err != nil {
		return sc, asCLI(err)
	}
	return sc, nil
}

// requestLink is the responder link {base}/r/{id}#{fp}.{labelKey}.
func requestLink(base string, rec *requestRecord) string {
	return base + "/r/" + url.PathEscape(rec.ID) + "#" + hushcrypto.Fingerprint(rec.pub) + "." + rec.LabelKey
}

// replyTokenHeader is the responder's X-Reply-Token for a request whose
// label key is labelKey (§1.4 "Reply authorisation"): the requester sends it
// too when it reads its own request's public key (rotate).
func replyTokenHeader(labelKey []byte) (map[string]string, error) {
	tok, err := hushcrypto.ReplyToken(labelKey)
	if err != nil {
		return nil, err
	}
	return map[string]string{"X-Reply-Token": hushcrypto.B64.EncodeToString(tok)}, nil
}

// outf and outln print to the user; like the rest of the CLI they ignore
// write errors on stdout/stderr (a closed pipe has no one left to tell).
func outf(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
func outln(w io.Writer, a ...any)               { _, _ = fmt.Fprintln(w, a...) }

func requestPath(id string, suffix string) string {
	return "/api/requests/" + url.PathEscape(id) + suffix
}

func tokenHeader(rec *requestRecord) map[string]string {
	return map[string]string{"X-Request-Token": rec.ManageToken}
}

// ---- create ----

type createRequestBody struct {
	PublicKey         string `json:"publicKey"`
	ReplyVerifier     string `json:"replyVerifier"`
	Label             string `json:"label"`
	Note              string `json:"note,omitempty"`
	ExpiresIn         int64  `json:"expiresIn"`
	ResponseExpiresIn int64  `json:"responseExpiresIn"`
}

type createRequestResp struct {
	ID          string `json:"id"`
	ExpiresAt   string `json:"expiresAt"`
	ManageToken string `json:"manageToken"`
}

// defaultMaxLabel is the label limit when the server doesn't report
// features.maxLabelLength (the web app's DEFAULT_MAX_LABEL).
const defaultMaxLabel = 100

func cmdRequestCreate(ctx context.Context, args []string, e env) error {
	const cmd = "request create"
	fs := flagSet(cmd)
	sf := addServerFlags(fs)
	labelF := fs.String("label", "", "")
	labelFileF := fs.String("label-file", "", "")
	noteFileF := fs.String("note-file", "", "")
	expF := fs.String("expires", "", "")
	respExpF := fs.String("response-expires", "", "")
	keyOutF := fs.String("key-out", "", "")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("%s: unexpected argument %q", cmd, pos[0])
	}
	keyOut := *keyOutF
	switch keyOut {
	case "":
		return usageErr("%s: --key-out FILE is required: the private key that opens the reply is written there (it is never printed)", cmd)
	case "-":
		return usageErr("%s: --key-out must be a file; the private key is never written to stdout", cmd)
	}
	if _, serr := os.Lstat(keyOut); serr == nil {
		return usageErr("%s: %s already exists; choose a new file for the request key (it is never overwritten)", cmd, termSafe(keyOut, false))
	}
	if flagWasSet(fs, "label") && flagWasSet(fs, "label-file") {
		return usageErr("%s: use either --label or --label-file", cmd)
	}
	label := *labelF
	if label != "" {
		outln(e.stderr, "hush-cli: warning: --label on the command line is visible to other local users and in shell history; prefer --label-file")
	}
	if *labelFileF != "" {
		if label, err = readTextFile(cmd+": --label-file", *labelFileF); err != nil {
			return err
		}
	}
	note := ""
	if *noteFileF != "" {
		if note, err = readTextFile(cmd+": --note-file", *noteFileF); err != nil {
			return err
		}
	}
	var expiresIn, respExpiresIn int64
	if *expF != "" {
		if expiresIn, err = parseExpiration(*expF); err != nil {
			return err
		}
	}
	if *respExpF != "" {
		if respExpiresIn, err = parseExpiration(*respExpF); err != nil {
			return err
		}
	}

	srv, err := sf.connect(cmd, e)
	if err != nil {
		return err
	}
	sc, err := srv.config(ctx)
	if err != nil {
		return err
	}
	base, err := srv.linksBase(cmd, &sc)
	if err != nil {
		return err
	}
	if sc.Features.Requests != nil && !*sc.Features.Requests {
		return usageErr("%s: this server has secret requests turned off", cmd)
	}
	if sc.Features.ReadOnly {
		return usageErr("%s: this server is read-only; requests are created elsewhere", cmd)
	}
	maxLabel := defaultMaxLabel
	if sc.Features.MaxLabelLength != nil && *sc.Features.MaxLabelLength > 0 {
		maxLabel = *sc.Features.MaxLabelLength
	}
	if label, err = labelText("label", label, maxLabel); err != nil {
		return err
	}
	maxNote := 0
	if sc.Features.MaxNoteLength != nil {
		maxNote = *sc.Features.MaxNoteLength
	}
	if note != "" && maxNote <= 0 {
		return usageErr("%s: this server does not allow request notes; drop --note-file", cmd)
	}
	if note, err = labelText("note", note, maxNote); err != nil {
		return err
	}
	if expiresIn, err = requestExpiry(sc, "--expires", expiresIn, defaultRequestExpiry(sc)); err != nil {
		return err
	}
	if respExpiresIn, err = requestExpiry(sc, "--response-expires", respExpiresIn, sc.Limits.DefaultExpiry); err != nil {
		return err
	}

	// Claim the key file before the request exists: if it can't be created,
	// nothing is sent.
	kf, err := e.files.orReal().openKeyOut(keyOut)
	if err != nil {
		return usageErr("%s: cannot create %s: %v", cmd, termSafe(keyOut, false), unwrapPathError(err))
	}
	written := false
	defer func() {
		if !written {
			_ = kf.Close()
			_ = os.Remove(keyOut)
		}
	}()

	priv, err := hushcrypto.GenerateRequestKey(nil)
	if err != nil {
		return err
	}
	pkcs8, err := priv.ECPKCS8()
	if err != nil {
		return err
	}
	// The label is always sealed, even when empty, and its key always travels
	// in the link: the server can then never slip in a label of its own.
	labelKey := hushcrypto.NewLinkKey()
	sealedLabel, sealedNote, err := sealRequestTexts(label, note, labelKey)
	if err != nil {
		return err
	}
	// The server learns only the reply token's verifier: the token comes
	// from the label key, which only the link carries.
	replyToken, err := hushcrypto.ReplyToken(labelKey)
	if err != nil {
		return err
	}
	body := createRequestBody{
		PublicKey: hushcrypto.B64.EncodeToString(priv.PublicKey()), Label: sealedLabel, Note: sealedNote,
		ReplyVerifier: hushcrypto.B64.EncodeToString(hushcrypto.ReplyVerifier(replyToken)),
		ExpiresIn:     expiresIn, ResponseExpiresIn: respExpiresIn,
	}
	var res createRequestResp
	if err := srv.c.call(ctx, request{method: http.MethodPost, path: "/api/requests", json: body}, &res); err != nil {
		var ae *apiError
		if !errors.As(err, &ae) && !errors.Is(err, context.Canceled) {
			// Not retried: the server may have created it. Without the
			// manage token nobody can use it, and it expires.
			return serverErr("%s: %v. The request may have been created anyway; it is unusable without its key and will expire. Run the command again", cmd, err)
		}
		return asCLI(err)
	}
	lk := hushcrypto.B64.EncodeToString(labelKey)
	rec := &requestRecord{
		ID: res.ID, PrivateKey: hushcrypto.B64.EncodeToString(pkcs8), PQSeed: hushcrypto.B64.EncodeToString(priv.PQSeed()),
		PublicKey: body.PublicKey, ManageToken: res.ManageToken, LabelKey: lk, Label: label, Note: note,
		CreatedAt: isoMillis(srv.c.clk.now()), ExpiresAt: res.ExpiresAt, priv: priv, pub: priv.PublicKey(), labelKey: labelKey,
	}
	if _, err := parseTime(res.ExpiresAt); err != nil || !secretIDRe.MatchString(res.ID) || len(res.ManageToken) < 16 || !printableASCII(res.ManageToken) {
		if secretIDRe.MatchString(res.ID) && printableASCII(res.ManageToken) && res.ManageToken != "" {
			cancelRequest(ctx, srv.c, rec)
		}
		return serverErr("%s: the server's answer is incomplete (request ID, manage token or expiry); nothing was saved", cmd)
	}
	data := rec.marshal()
	_, werr := kf.Write(data)
	if werr == nil {
		werr = kf.Sync()
	}
	if cerr := kf.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		// Without the key file the request is useless: take it down again.
		msg := "it was revoked again"
		if !cancelRequest(ctx, srv.c, rec) {
			msg = "it could not be revoked and will expire unanswerable; do not share it"
		}
		_ = os.Remove(keyOut)
		written = true
		return usageErr("%s: writing %s failed (%v); %s", cmd, termSafe(keyOut, false), werr, msg)
	}
	written = true
	outln(e.stdout, requestLink(base, rec))
	outf(e.stderr, "Request key saved to %s (keep it private; it opens the reply). The link works until %s.\n",
		termSafe(keyOut, false), termSafe(res.ExpiresAt, false))
	return nil
}

// Request texts (docs/DESIGN.md §1.4, "Label and note"): the label and the
// note are text payloads sealed with the label key, each tagged with its
// field, and the label says whether a note exists. The server can then neither
// swap the two nor drop or add a note unnoticed. Key order matches the web's
// sealRequestTexts (JSON.stringify): v, type, text, field[, hasNote].
const (
	requestFieldLabel = "label"
	requestFieldNote  = "note"
)

// sealRequestField seals one request text; hasNote is nil for the note.
func sealRequestField(text, field string, hasNote *bool, labelKey []byte) (string, error) {
	p, err := hushcrypto.TextPayload{Text: text}.Marshal()
	if err != nil {
		return "", err
	}
	// TextPayload.Marshal writes {"v":1,"type":"text","text":…} exactly like
	// the browser; the field tag (and the note flag) follow its last key.
	tag := `,"field":"` + field + `"`
	if hasNote != nil {
		tag += fmt.Sprintf(`,"hasNote":%t`, *hasNote)
	}
	p = append(p[:len(p)-1], tag+"}"...)
	env, _, err := hushcrypto.SealEnvelope(p, labelKey, "")
	if err != nil {
		return "", err
	}
	return hushcrypto.B64.EncodeToString(env), nil
}

// sealRequestTexts seals a request's label (always, even when empty) and
// note ("" when there is none) with the label key.
func sealRequestTexts(label, note string, labelKey []byte) (sealedLabel, sealedNote string, err error) {
	hasNote := note != ""
	if sealedLabel, err = sealRequestField(label, requestFieldLabel, &hasNote, labelKey); err != nil {
		return "", "", err
	}
	if hasNote {
		if sealedNote, err = sealRequestField(note, requestFieldNote, nil, labelKey); err != nil {
			return "", "", err
		}
	}
	return sealedLabel, sealedNote, nil
}

// errRequestTexts: a label or note that does not open as what it is sent as.
var errRequestTexts = errors.New("request label or note does not open with the label key")

// openRequestField opens one sealed request text and checks its field tag;
// hasNote is reported for the label only.
func openRequestField(ct, field string, labelKey []byte) (text string, hasNote bool, err error) {
	env, err := hushcrypto.DecodeB64Strict(ct)
	if err != nil {
		return "", false, errRequestTexts
	}
	plain, _, err := hushcrypto.OpenEnvelope(env, labelKey, "")
	if err != nil {
		return "", false, errRequestTexts
	}
	p, err := parsePayloadStrict(plain)
	if err != nil {
		return "", false, errRequestTexts
	}
	t, ok := p.(*hushcrypto.TextPayload)
	if !ok {
		return "", false, errRequestTexts
	}
	// The tags by their exact names, like the web app (strictObject).
	m, err := strictObject(plain)
	if err != nil {
		return "", false, errRequestTexts
	}
	if f, isStr := jsonString(m, "field"); !isStr || f != field {
		return "", false, errRequestTexts
	}
	if field == requestFieldLabel {
		if hasNote, ok = jsonBool(m, "hasNote"); !ok {
			return "", false, errRequestTexts
		}
	}
	return t.Text, hasNote, nil
}

// openSealedRequestTexts opens a request's label and note with the link's
// label key. The label must be there (every request seals one, even an empty
// one), each text must be the field it is sent as, and a note must be present
// exactly when the label says so: a label or note the server replaced,
// swapped, dropped or added fails with errRequestTexts.
func openSealedRequestTexts(sealedLabel, sealedNote string, labelKey []byte) (label, note string, err error) {
	if sealedLabel == "" {
		return "", "", errRequestTexts
	}
	label, hasNote, err := openRequestField(sealedLabel, requestFieldLabel, labelKey)
	if err != nil {
		return "", "", err
	}
	if hasNote != (sealedNote != "") {
		return "", "", errRequestTexts
	}
	if hasNote {
		if note, _, err = openRequestField(sealedNote, requestFieldNote, labelKey); err != nil {
			return "", "", err
		}
	}
	return label, note, nil
}

// readTextFile reads a small UTF-8 text file (labels, notes); one trailing
// newline, as editors add, is dropped.
func readTextFile(what, path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the user names their own input file
	if err != nil {
		return "", usageErr("%s: %v", what, unwrapPathError(err))
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxNoteBytes+1))
	if err != nil {
		return "", usageErr("%s: %v", what, err)
	}
	if len(b) > maxNoteBytes {
		return "", usageErr("%s: the file is larger than %d bytes", what, maxNoteBytes)
	}
	if !utf8.Valid(b) {
		return "", usageErr("%s: the file is not UTF-8 text", what)
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), nil
}

// defaultRequestExpiry: the longest preset within maxExpiry, as the web form
// preselects; else the server's default.
func defaultRequestExpiry(sc serverConfig) int64 {
	best := int64(0)
	for _, x := range sc.Limits.Expiries {
		if (sc.Limits.MaxExpiry == 0 || x <= sc.Limits.MaxExpiry) && x > best {
			best = x
		}
	}
	if best == 0 {
		return sc.Limits.DefaultExpiry
	}
	return best
}

// requestExpiry applies the server's expiry rules (presets, custom range,
// minimum, forced value) to a request lifetime; sec == 0 means the default.
func requestExpiry(sc serverConfig, flagName string, sec, def int64) (int64, error) {
	explicit := sec != 0
	minExp := int64(0)
	if p := sc.Policy; p != nil {
		minExp = p.MinExpiry
		if p.ForceExpiry != nil && *p.ForceExpiry > 0 {
			if explicit && sec != *p.ForceExpiry {
				return 0, usageErr("request create: this server requires %s to be exactly %s", flagName, formatSeconds(*p.ForceExpiry))
			}
			return *p.ForceExpiry, nil
		}
	}
	if !explicit {
		sec = def
	}
	if sec <= 0 {
		sec = 3600
	}
	allowed := sec >= minExp && (sc.Limits.MaxExpiry == 0 || sec <= sc.Limits.MaxExpiry)
	if allowed {
		preset := false
		for _, x := range sc.Limits.Expiries {
			preset = preset || x == sec
		}
		allowed = preset || sc.Limits.AllowCustomExpiry
	}
	if allowed {
		return sec, nil
	}
	var opts []string
	for _, x := range sc.Limits.Expiries {
		if x >= minExp {
			opts = append(opts, formatSeconds(x))
		}
	}
	msg := fmt.Sprintf("request create: %s %s is not allowed by this server (allowed: %s", flagName, formatSeconds(sec), strings.Join(opts, ", "))
	if sc.Limits.AllowCustomExpiry {
		msg += fmt.Sprintf(", or anything from %s to %s", formatSeconds(max(minExp, 1)), formatSeconds(sc.Limits.MaxExpiry))
	}
	return 0, usageErr("%s)", msg)
}

// cancelRequest revokes a request (best effort; never retried).
func cancelRequest(ctx context.Context, c *client, rec *requestRecord) bool {
	err := c.call(context.WithoutCancel(ctx), request{method: http.MethodDelete, path: requestPath(rec.ID, ""), headers: tokenHeader(rec)}, nil)
	return err == nil
}

// ---- status ----

type requestResponseInfo struct {
	Status             string  `json:"status"`
	SecretID           *string `json:"secretId"`
	EphemeralPublicKey *string `json:"ephemeralPublicKey"`
	FulfilledAt        *string `json:"fulfilledAt"`
}

// transientErr marks a failed status poll worth repeating while waiting
// (network, timeouts, 5xx, 429), as opposed to a definite answer.
type transientErr struct{ error }

func (e transientErr) Unwrap() error { return e.error }

// requestState asks the server (with the manage token) for the request's
// state. It is a read: retried like other lookups.
func requestState(ctx context.Context, c *client, cmd string, rec *requestRecord) (requestResponseInfo, error) {
	var info requestResponseInfo
	err := c.call(ctx, request{method: http.MethodGet, path: requestPath(rec.ID, "/response"), headers: tokenHeader(rec), retry: true}, &info)
	if err != nil {
		var ae *apiError
		var ce *cliError
		switch {
		case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
			return info, &cliError{exitClosed, fmt.Sprintf("%s: %s does not know this request: it expired and was removed, was revoked, or the key file belongs to another server (check --url)", cmd, c.base)}
		case errors.As(err, &ae) && (ae.Status >= 500 || ae.Status == http.StatusTooManyRequests),
			!errors.As(err, &ae) && errors.As(err, &ce) && ce.code == exitServer: // network, timeouts
			return info, transientErr{asCLI(err)}
		}
		return info, asCLI(err)
	}
	switch info.Status {
	case "open", "fulfilling", "fulfilled", "cancelled", "expired":
	default:
		return info, serverErr("%s: the server reported an unknown status %q", cmd, termSafe(info.Status, false))
	}
	return info, nil
}

// Injectable for tests.
var minPollInterval = time.Second

func cmdRequestStatus(ctx context.Context, args []string, e env) error {
	const cmd = "request status"
	fs := flagSet(cmd)
	sf := addServerFlags(fs)
	keyF := fs.String("key", "", "")
	waitF := fs.Bool("wait", false, "")
	intervalF := fs.String("interval", "10s", "")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("%s: unexpected argument %q", cmd, pos[0])
	}
	rec, err := loadKeyFile(*keyF, e)
	if err != nil {
		return err
	}
	// With --wait, --timeout bounds the whole wait; each poll keeps the
	// usual per-call limit (HUSH_TIMEOUT or the default).
	var waitLimit time.Duration
	if *waitF && *sf.to.call != "" {
		if waitLimit, err = parseWaitDuration("--timeout", *sf.to.call, 366*24*time.Hour); err != nil {
			return err
		}
		*sf.to.call = ""
	}
	interval, err := parseWaitDuration("--interval", *intervalF, 24*time.Hour)
	if err != nil {
		return err
	}
	if interval < minPollInterval {
		return usageErr("%s: --interval must be at least %v", cmd, minPollInterval)
	}
	if !*waitF && (flagWasSet(fs, "interval")) {
		return usageErr("%s: --interval only applies with --wait", cmd)
	}
	srv, err := sf.connect(cmd, e)
	if err != nil {
		return err
	}
	var deadline time.Time
	if waitLimit > 0 {
		deadline = srv.c.clk.now().Add(waitLimit)
	}
	announced, uploading := false, false
	last := "open"
	for {
		info, err := requestState(ctx, srv.c, cmd, rec)
		waiting := info.Status == "open" || info.Status == "fulfilling" // fulfilling: the reply's file is still arriving
		switch {
		case err != nil && *waitF && errors.As(err, new(transientErr)) && ctx.Err() == nil:
			// A server hiccup while waiting: keep waiting (the poll itself
			// already retried).
			outf(e.stderr, "hush-cli: %s (still waiting)\n", termSafe(err.Error(), false))
		case err != nil:
			return err
		case !waiting || !*waitF:
			return reportStatus(e, rec, info, *keyF, sf.urlHint())
		}
		if err == nil {
			last = info.Status
		}
		if !announced {
			outf(e.stderr, "Waiting for a reply (checking every %v)...\n", interval)
			announced = true
		}
		if last == "fulfilling" && !uploading {
			outln(e.stderr, "A reply has arrived; its file is still being uploaded...")
			uploading = true
		}
		if !deadline.IsZero() && !srv.c.clk.now().Add(interval).Before(deadline) {
			outf(e.stdout, "status: %s\n", last)
			if last == "fulfilling" {
				return &cliError{exitPending, fmt.Sprintf("%s: the reply's file did not finish uploading within %v", cmd, waitLimit)}
			}
			return &cliError{exitPending, fmt.Sprintf("%s: no reply within %v; the request is still open", cmd, waitLimit)}
		}
		if serr := srv.c.clk.sleep(ctx, interval); serr != nil {
			return serr
		}
	}
}

// parseWaitDuration accepts Go durations (90s, 1h30m) and the CLI's
// expiration syntax (2d, 1w).
func parseWaitDuration(flagName, s string, limit time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		sec, perr := parseExpiration(s)
		if perr != nil || sec > int64(limit/time.Second) {
			return 0, usageErr("%s must be a duration like 30s, 10m, 2h or 1d (at most %v): %q", flagName, limit, s)
		}
		d = time.Duration(sec) * time.Second
	}
	if d <= 0 || d > limit {
		return 0, usageErr("%s must be a duration like 30s, 10m, 2h or 1d (at most %v): %q", flagName, limit, s)
	}
	return d, nil
}

func reportStatus(e env, rec *requestRecord, info requestResponseInfo, keyPath, urlArgs string) error {
	outf(e.stdout, "status: %s\n", info.Status)
	outf(e.stdout, "expires: %s\n", termSafe(rec.ExpiresAt, false))
	switch info.Status {
	case "fulfilled":
		if info.FulfilledAt != nil {
			outf(e.stdout, "replied: %s\n", termSafe(*info.FulfilledAt, false))
		}
		if rec.Collected {
			outln(e.stderr, "The reply was already collected with this key.")
		} else {
			outf(e.stderr, "A reply is waiting; collect it (one time) with: hush-cli request fetch%s --key %s\n", urlArgs, termSafe(keyPath, false))
		}
		return nil
	case "fulfilling":
		outln(e.stderr, "A reply has arrived, but its file is still being uploaded; collect it once the upload is complete (\"request status --wait\" waits for it). If the upload never completes, the request reopens.")
		return nil
	case "cancelled", "expired":
		return &cliError{exitClosed, fmt.Sprintf("request status: the request is %s; it can no longer be answered", info.Status)}
	}
	return nil
}

// ---- fetch ----

func cmdRequestFetch(ctx context.Context, args []string, e env) error {
	const cmd = "request fetch"
	fs := flagSet(cmd)
	sf := addServerFlags(fs)
	keyF := fs.String("key", "", "")
	outF := fs.String("output", "", "")
	fs.StringVar(outF, "o", "", "")
	force := fs.Bool("force", false, "")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("%s: unexpected argument %q", cmd, pos[0])
	}
	rec, err := loadKeyFile(*keyF, e)
	if err != nil {
		return err
	}
	// Check -o before anything is opened (openSecret checks again).
	if _, oerr := outputMode(*outF, *force); oerr != nil {
		return oerr
	}
	srv, err := sf.connect(cmd, e)
	if err != nil {
		return err
	}
	info, err := requestState(ctx, srv.c, cmd, rec)
	if err != nil {
		return err
	}
	switch info.Status {
	case "open":
		return &cliError{exitPending, fmt.Sprintf("%s: no reply yet; wait for one with: hush-cli request status --key %s --wait", cmd, termSafe(*keyF, false))}
	case "fulfilling":
		return &cliError{exitPending, fmt.Sprintf("%s: the reply is still being uploaded; try again later, or wait for it with: hush-cli request status --key %s --wait (not_ready)", cmd, termSafe(*keyF, false))}
	case "cancelled", "expired":
		return &cliError{exitClosed, fmt.Sprintf("%s: the request is %s; there is no reply to collect", cmd, info.Status)}
	}
	if info.SecretID == nil || !secretIDRe.MatchString(*info.SecretID) || info.EphemeralPublicKey == nil {
		return serverErr("%s: the server reported a reply but did not say where it is", cmd)
	}
	material, err := hushcrypto.DecodeB64Strict(*info.EphemeralPublicKey)
	if err != nil {
		return cryptoErr("%s: the reply's key material is malformed", cmd)
	}
	linkKey, err := hushcrypto.RecoverResponseKey(rec.ID, rec.priv, material)
	if err != nil {
		return cryptoErr("%s: the reply's key material is invalid: %v", cmd, err)
	}
	// Only someone holding the whole link (its label key) can have made the
	// reply: it carries a MAC under a key from the label key (§1.4).
	verify := func(mac string) error { return hushcrypto.VerifyReplyMAC(rec.labelKey, rec.ID, material, mac) }
	if err := openSecret(ctx, srv.c, e, openParams{id: *info.SecretID, linkKey: linkKey, out: *outF, force: *force, onlyPasswordless: true, verifyReply: verify}); err != nil {
		if rec.Collected && exitCodeOf(err) == exitServer {
			return serverErr("%v (this key file says the reply was already collected; replies open once)", err)
		}
		return err
	}
	markRecord(*keyF, rec, func(r *requestRecord) { r.Collected = true }, e)
	return nil
}

func exitCodeOf(err error) int {
	var ce *cliError
	if errors.As(err, &ce) {
		return ce.code
	}
	return exitServer
}

// ---- revoke ----

func cmdRequestRevoke(ctx context.Context, args []string, e env) error {
	const cmd = "request revoke"
	fs := flagSet(cmd)
	sf := addServerFlags(fs)
	keyF := fs.String("key", "", "")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("%s: unexpected argument %q", cmd, pos[0])
	}
	rec, err := loadKeyFile(*keyF, e)
	if err != nil {
		return err
	}
	srv, err := sf.connect(cmd, e)
	if err != nil {
		return err
	}
	// Deleting is sent once (never retried); repeating it by hand is safe.
	err = srv.c.call(ctx, request{method: http.MethodDelete, path: requestPath(rec.ID, ""), headers: tokenHeader(rec)}, nil)
	var ae *apiError
	switch {
	case err == nil:
		outln(e.stderr, "Request revoked: its link no longer works, and an uncollected reply was deleted.")
	case errors.As(err, &ae) && ae.Status == http.StatusConflict:
		outln(e.stderr, "The request was already revoked.")
	case errors.As(err, &ae) && ae.Status == http.StatusNotFound:
		return &cliError{exitClosed, fmt.Sprintf("%s: %s does not know this request: it expired and was removed, or the key file belongs to another server (check --url)", cmd, srv.c.base)}
	case errors.As(err, &ae) || errors.Is(err, context.Canceled):
		return asCLI(err)
	default:
		return serverErr("%s: %v. The request may or may not have been revoked; run the command again (repeating it is safe)", cmd, err)
	}
	markRecord(*keyF, rec, func(r *requestRecord) { r.Cancelled = true }, e)
	return nil
}

// ---- rotate ----

type publicRequest struct {
	ID          string  `json:"id"`
	Label       string  `json:"label"`
	Note        string  `json:"note"`
	PublicKey   string  `json:"publicKey"`
	KeyVersion  *int    `json:"keyVersion"`
	ExpiresAt   string  `json:"expiresAt"`
	Status      string  `json:"status"`
	RequestedBy *string `json:"requestedBy"`
}

// getPublicRequest reads a request as its responder does: with the reply
// token derived from the label key (without it the server answers 404).
func getPublicRequest(ctx context.Context, c *client, id string, labelKey []byte) (publicRequest, error) {
	var pr publicRequest
	hdr, err := replyTokenHeader(labelKey)
	if err != nil {
		return pr, err
	}
	err = c.call(ctx, request{method: http.MethodGet, path: requestPath(id, ""), headers: hdr, retry: true}, &pr)
	return pr, err
}

func cmdRequestRotate(ctx context.Context, args []string, e env) error {
	const cmd = "request rotate"
	fs := flagSet(cmd)
	sf := addServerFlags(fs)
	keyF := fs.String("key", "", "")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageErr("%s: unexpected argument %q", cmd, pos[0])
	}
	path := *keyF
	rec, err := loadKeyFile(path, e)
	if err != nil {
		return err
	}
	old, err := os.ReadFile(path) //nolint:gosec // G304: the user's own key file
	if err != nil {
		return usageErr("%s: %v", cmd, unwrapPathError(err))
	}
	srv, err := sf.connect(cmd, e)
	if err != nil {
		return err
	}
	var sc *serverConfig
	if srv.linkURL == "" {
		c, cerr := srv.config(ctx)
		if cerr != nil {
			return cerr
		}
		sc = &c
	}
	base, err := srv.linksBase(cmd, sc)
	if err != nil {
		return err
	}

	priv, err := hushcrypto.GenerateRequestKey(nil)
	if err != nil {
		return err
	}
	pkcs8, err := priv.ECPKCS8()
	if err != nil {
		return err
	}
	next := *rec
	next.PrivateKey = hushcrypto.B64.EncodeToString(pkcs8)
	next.PQSeed = hushcrypto.B64.EncodeToString(priv.PQSeed())
	next.PublicKey = hushcrypto.B64.EncodeToString(priv.PublicKey())
	next.priv, next.pub = priv, priv.PublicKey()

	// The new keys are on disk BEFORE the server learns the new public key,
	// so whatever reply arrives can always be opened.
	if werr := writeKeyFileAtomic(path, next.marshal(), e.files); werr != nil {
		return usageErr("%s: cannot write the new key to %s (%v); nothing was changed", cmd, termSafe(path, false), unwrapPathError(werr))
	}
	err = srv.c.call(ctx, request{method: http.MethodPut, path: requestPath(rec.ID, "/key"), headers: tokenHeader(rec),
		json: map[string]string{"publicKey": next.PublicKey}}, nil)
	if err == nil {
		printRotated(e, base, &next, path)
		return nil
	}
	// A lost answer may hide a success: ask the server which key it has.
	var ae *apiError
	definite := errors.As(err, &ae) && ae.Status < 500 && ae.Status != http.StatusTooManyRequests
	confirmedOld := false
	if !definite {
		if pr, gerr := getPublicRequest(context.WithoutCancel(ctx), srv.c, rec.ID, rec.labelKey); gerr == nil {
			if pr.PublicKey == next.PublicKey {
				outln(e.stderr, "hush-cli: note: the server's answer was lost, but it has the new key.")
				printRotated(e, base, &next, path)
				return nil
			}
			confirmedOld = pr.PublicKey == rec.PublicKey
		}
	}
	cause := err.Error()
	if errors.As(err, &ae) && ae.Status == http.StatusConflict {
		cause = "the request is no longer open, so its key can't be replaced"
	}
	if rerr := writeKeyFileAtomic(path, old, e.files); rerr != nil {
		alt, aerr := saveAside(path, old, e.files)
		if aerr != nil {
			return serverErr("%s: the server did not take the new key (%s), and restoring %s failed (%v; %v). The file now holds a key the server may not know", cmd, cause, termSafe(path, false), unwrapPathError(rerr), unwrapPathError(aerr))
		}
		return serverErr("%s: the server did not take the new key (%s), and restoring %s failed (%v). The old key was saved to %s; use that file", cmd, cause, termSafe(path, false), unwrapPathError(rerr), termSafe(alt, false))
	}
	if definite || confirmedOld {
		return asCLIPrefixed(cmd, err, cause, "the old key and link still work")
	}
	// Unknown outcome: the server might have the new key after all. Keep it
	// next to the restored file so a reply to either can be opened.
	if alt, aerr := saveAside(path, next.marshal(), e.files); aerr == nil {
		return serverErr("%s: %s. It is unclear whether the server took the new key; %s holds the old key again and %s the new one. Check with \"request status\" and run rotate again", cmd, cause, termSafe(path, false), termSafe(alt, false))
	}
	return serverErr("%s: %s. It is unclear whether the server took the new key; %s holds the old key again. Run rotate again", cmd, cause, termSafe(path, false))
}

func asCLIPrefixed(cmd string, err error, cause, tail string) error {
	code := exitCodeOf(asCLI(err))
	return &cliError{code, fmt.Sprintf("%s: %s; nothing was changed (%s)", cmd, cause, tail)}
}

// saveAside writes a key record next to path under a new name (0600, O_EXCL).
func saveAside(path string, data []byte, fs *fileOps) (string, error) {
	var lastErr error
	for i := 1; i < 100; i++ {
		alt := fmt.Sprintf("%s.%d", path, i)
		f, err := fs.orReal().openKeyOut(alt)
		if errors.Is(err, os.ErrExist) {
			lastErr = err
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(alt)
			return "", err
		}
		return alt, nil
	}
	return "", lastErr
}

func printRotated(e env, base string, rec *requestRecord, path string) {
	outln(e.stdout, requestLink(base, rec))
	outf(e.stderr, "Key pair replaced; %s holds the new key. Links sent before no longer work: send this one instead.\n", termSafe(path, false))
}

// urlHint repeats the server flags the user passed (--url, --api, --config)
// so a suggested follow-up command reaches the same server.
// Empty when the server came from the environment or the config file.
func (sf serverFlags) urlHint() string {
	var b strings.Builder
	for _, f := range []struct {
		name string
		v    *string
	}{{"url", sf.url}, {"api", sf.api}, {"config", sf.cfg}} {
		if flagWasSet(sf.fs, f.name) && *f.v != "" {
			b.WriteString(" --" + f.name + " " + termSafe(*f.v, false))
		}
	}
	return b.String()
}
