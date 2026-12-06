package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

// ---- helpers ----

func (h *harness) request(stdin string, envs map[string]string, sub string, args ...string) result {
	h.t.Helper()
	return h.run(stdin, envs, append([]string{"request", sub, "--url", h.ts.URL}, args...)...)
}

// mustCreateRequest creates a request with the label from a file and returns
// the responder link and the key file.
func (h *harness) mustCreateRequest(label string, args ...string) (link, keyPath string) {
	h.t.Helper()
	dir := h.t.TempDir()
	keyPath = filepath.Join(dir, "req.json")
	lf := writeFile(h.t, dir, "label.txt", []byte(label))
	r := h.request("", nil, "create", append([]string{"--label-file", lf, "--key-out", keyPath}, args...)...)
	if r.code != 0 {
		h.t.Fatalf("request create failed (%d): %s", r.code, r.stderr)
	}
	return strings.TrimSpace(r.stdout), keyPath
}

// respond answers with the link on the first line of stdin and the reply after it.
func (h *harness) respond(link, reply string, args ...string) result {
	h.t.Helper()
	return h.run(link+"\n"+reply, nil, append([]string{"respond", "-"}, args...)...)
}

// readFile reads a test file ("" if it is missing).
func readFile(path string) []byte {
	b, _ := os.ReadFile(path) //nolint:gosec // G304: test files in t.TempDir()
	return b
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func loadRec(t *testing.T, path string) *requestRecord {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // G304: test files in t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := parseRequestRecord(raw)
	if err != nil {
		t.Fatalf("key file %s: %v", path, err)
	}
	return rec
}

func (h *harness) count(method, pathSuffix string) int {
	n := 0
	for _, r := range h.requests() {
		if r.Method == method && strings.HasSuffix(r.URL.Path, pathSuffix) {
			n++
		}
	}
	return n
}

// noKeyMaterial fails if a private key, seed or manage token shows up in any output.
func noKeyMaterial(t *testing.T, rec *requestRecord, rs ...result) {
	t.Helper()
	for _, r := range rs {
		for _, s := range []string{rec.PrivateKey, rec.PQSeed, rec.ManageToken} {
			if strings.Contains(r.stdout, s) || strings.Contains(r.stderr, s) {
				t.Fatalf("key material leaked into output: %+v", r)
			}
		}
	}
}

var requestLinkRe = regexp.MustCompile(`^(http://[^/]+)/r/([A-Za-z0-9_-]{8,64})#([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})$`)

// ---- round trips ----

func TestRequestRoundTripCLIToCLI(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "req.json")
	label := writeFile(t, dir, "label.txt", []byte("DB password for ticket #4711 ✓\n"))
	note := writeFile(t, dir, "note.txt", []byte("read-only user, please\nthanks"))
	cr := h.request("", nil, "create", "--label-file", label, "--note-file", note, "--key-out", keyPath, "--expires", "1d", "--response-expires", "1h")
	if cr.code != 0 {
		t.Fatalf("create: %+v", cr)
	}
	link := strings.TrimSpace(cr.stdout)
	m := requestLinkRe.FindStringSubmatch(link)
	if len(m) != 5 || m[1] != h.ts.URL {
		t.Fatalf("link %q", link)
	}
	st, err := os.Stat(keyPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", st.Mode(), err)
	}
	rec := loadRec(t, keyPath)
	if rec.ID != m[2] || hushcrypto.Fingerprint(rec.pub) != m[3] || rec.LabelKey != m[4] ||
		rec.Label != "DB password for ticket #4711 ✓" || rec.Note != "read-only user, please\nthanks" {
		t.Fatalf("record does not match the link: %+v", rec)
	}

	sr := h.request("", nil, "status", "--key", keyPath)
	if sr.code != 0 || !strings.HasPrefix(sr.stdout, "status: open\nexpires: ") {
		t.Fatalf("status: %+v", sr)
	}
	expectCode(t, h.request("", nil, "fetch", "--key", keyPath), exitPending, "no reply yet")

	rr := h.respond(link, "hunter2 ✓\n")
	if rr.code != 0 || !strings.Contains(rr.stderr, "Label: DB password for ticket #4711 ✓") ||
		!strings.Contains(rr.stderr, "Note:  read-only user, please\n       thanks") || !strings.Contains(rr.stderr, "unverified requester") {
		t.Fatalf("respond: %+v", rr)
	}
	// The keyVersion of the fetch went along with the reply.
	sr = h.request("", nil, "status", "--key", keyPath)
	if sr.code != 0 || !strings.Contains(sr.stdout, "status: fulfilled\n") || !strings.Contains(sr.stdout, "replied: ") || !strings.Contains(sr.stderr, "request fetch") {
		t.Fatalf("status after reply: %+v", sr)
	}
	fr := h.request("", nil, "fetch", "--key", keyPath)
	if fr.code != 0 || fr.stdout != "hunter2 ✓\n" {
		t.Fatalf("fetch: %+v", fr)
	}
	if !loadRec(t, keyPath).Collected {
		t.Fatal("key file not marked collected")
	}
	if st, _ := os.Stat(keyPath); st.Mode().Perm() != 0o600 {
		t.Fatalf("rewritten key file mode %v", st.Mode())
	}
	// One-time: a second fetch fails and says why.
	again := h.request("", nil, "fetch", "--key", keyPath)
	expectCode(t, again, exitServer, "already collected")
	// Answered: a second reply is refused before anything is sent.
	expectCode(t, h.respond(link, "again"), exitClosed, "already been answered")
	noKeyMaterial(t, rec, cr, sr, rr, fr, again)
	if n := h.count("POST", "/response"); n != 1 {
		t.Fatalf("%d replies posted", n)
	}
}

func TestRequestFileReplyAndOutputSafety(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	h := newHarness(t, nil, nil)
	link, keyPath := h.mustCreateRequest("the config")
	src := t.TempDir()
	data := bytes.Repeat([]byte("0123456789"), 300_000) // > 1 chunk
	f := writeFile(t, src, ".bashrc", data)
	rr := h.run(link+"\n", nil, "respond", "-", "--file", f)
	if rr.code != 0 {
		t.Fatalf("respond --file: %+v", rr)
	}
	out := t.TempDir()
	t.Chdir(out)
	// An existing -o is refused before the one-time reply is opened.
	existing := writeFile(t, out, "taken", []byte("keep"))
	expectCode(t, h.request("", nil, "fetch", "--key", keyPath, "-o", existing), exitUsage, "already exists")
	if h.count("POST", "/open") != 0 {
		t.Fatal("opened despite the -o conflict")
	}
	// The sender's name is made safe: no dotfile in the requester's directory.
	fr := h.request("", nil, "fetch", "--key", keyPath)
	if fr.code != 0 || !strings.Contains(fr.stderr, "_bashrc") {
		t.Fatalf("fetch: %+v", fr)
	}
	if got := readFile(filepath.Join(out, "_bashrc")); !bytes.Equal(got, data) {
		t.Fatal("saved file differs")
	}
	if _, err := os.Stat(filepath.Join(out, ".bashrc")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dotfile created")
	}
}

// A requester (or anyone holding the label key) cannot drive the
// responder's terminal through the label or note.
func TestRespondEscapesLabelAndNote(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	priv, _ := hushcrypto.GenerateRequestKey(nil)
	lk := hushcrypto.NewLinkKey()
	// U+009B is the C1 CSI (as a rune: "\x9b" alone would not be valid UTF-8 and couldn't be sealed).
	label, note, err := sealRequestTexts("pay me\x1b]0;pwned\x07\x1b[2J\rLabel: fake\u202e", "note\u009b31m\u2066x", lk)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := rawCreateRequest(t, h, priv.PublicKey(), lk, label, note)
	link := h.ts.URL + "/r/" + id + "#" + hushcrypto.Fingerprint(priv.PublicKey()) + "." + hushcrypto.B64.EncodeToString(lk)
	r := h.respond(link, "x")
	if r.code != 0 || hasTerminalControl(r.stderr) || !strings.Contains(r.stderr, `\x1b]0;pwned\x07`) || !strings.Contains(r.stderr, "Note:  note") {
		t.Fatalf("label not escaped: %+v", r)
	}
}

// rawCreateRequest creates a request through the API directly (as a browser
// would) and returns its ID and manage token.
func rawCreateRequest(t *testing.T, h *harness, pub, labelKey []byte, label, note string) (string, string) {
	t.Helper()
	tok, err := hushcrypto.ReplyToken(labelKey)
	if err != nil {
		t.Fatal(err)
	}
	body := mustJSON(t, createRequestBody{PublicKey: hushcrypto.B64.EncodeToString(pub), Label: label, Note: note, ExpiresIn: 86400, ResponseExpiresIn: 3600,
		ReplyVerifier: hushcrypto.B64.EncodeToString(hushcrypto.ReplyVerifier(tok))})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, h.ts.URL+"/api/requests", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hush-Client", "1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out createRequestResp
	if res.StatusCode != http.StatusCreated || json.NewDecoder(res.Body).Decode(&out) != nil {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("create request: %d %s", res.StatusCode, b)
	}
	return out.ID, out.ManageToken
}

// ---- key file format and browser interop ----

type browserFixture struct {
	Export          string `json:"export"`
	LabelCiphertext string `json:"labelCiphertext"`
	NoteCiphertext  string `json:"noteCiphertext"`
	Fingerprint     string `json:"fingerprint"`
	// The web's reply token and verifier for the export's label key, and a
	// reply sealed by the web's respond code (with its MAC, §1.4).
	ReplyToken    string       `json:"replyToken"`
	ReplyVerifier string       `json:"replyVerifier"`
	Reply         fixtureReply `json:"reply"`
}

// fixtureReply is a request reply sealed by one implementation for the other.
type fixtureReply struct {
	Ciphertext          string `json:"ciphertext"`
	ResponseKeyMaterial string `json:"responseKeyMaterial"`
	Text                string `json:"text"`
}

func loadBrowserFixture(t *testing.T) browserFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(pkgDir, "testdata", "browser-request-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f browserFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// The fixture was exported by the web app's own code (testdata/gen-browser-request.ts):
// WebCrypto PKCS#8, a noble ML-KEM seed, JSON.stringify of the record.
func TestBrowserExportFixtureIsReadAndReproducedExactly(t *testing.T) {
	t.Parallel()

	f := loadBrowserFixture(t)
	rec, err := parseRequestRecord([]byte(f.Export))
	if err != nil {
		t.Fatalf("browser export refused: %v", err)
	}
	// hushcrypto rebuilt the public key from both private parts.
	if hushcrypto.Fingerprint(rec.pub) != f.Fingerprint || !strings.HasPrefix(rec.Label, "Database password") || rec.Note == "" {
		t.Fatalf("fixture: %+v", rec)
	}
	// Writing it back gives the browser's bytes exactly (key order, escaping, omitted keys).
	if got := string(rec.marshal()); got != f.Export {
		t.Fatalf("re-export differs:\n got %s\nwant %s", got, f.Export)
	}
	// Pasted with surrounding whitespace, as the browser's import accepts.
	if _, err := parseRequestRecord([]byte("\n  " + f.Export + "\r\n")); err != nil {
		t.Fatal(err)
	}
}

// A browser-made request (browser keys and browser-sealed label/note) answered
// by the CLI and collected by the CLI with the browser's exported key.
func TestBrowserRequestAnsweredAndCollectedByCLI(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	f := loadBrowserFixture(t)
	brec, err := parseRequestRecord([]byte(f.Export))
	if err != nil {
		t.Fatal(err)
	}
	id, tok := rawCreateRequest(t, h, brec.pub, brec.labelKey, f.LabelCiphertext, f.NoteCiphertext)
	// The browser stores the server's ID and token in the same record.
	var m map[string]any
	_ = json.Unmarshal([]byte(f.Export), &m)
	m["id"], m["manageToken"] = id, tok
	exp := mustJSON(t, m) // another serialisation of the same JSON (Go's escaping and key order)
	keyPath := writeFile(t, t.TempDir(), "browser-export.json", exp)
	link := h.ts.URL + "/r/" + id + "#" + f.Fingerprint + "." + brec.LabelKey

	r := h.respond(link, "from the CLI")
	if r.code != 0 || !strings.Contains(r.stderr, "Label: Database password for ticket #4711 — «prod» ✓") || !strings.Contains(r.stderr, "Please send the read-only one.") {
		t.Fatalf("respond to browser request: %+v", r)
	}
	fr := h.request("", nil, "fetch", "--key", keyPath)
	if fr.code != 0 || fr.stdout != "from the CLI" {
		t.Fatalf("fetch with browser key: %+v", fr)
	}
}

// The CLI's key file is the browser's v2 record, and the reply can be
// recovered from it the way the browser's inbox does (no CLI code involved).
func TestCLIKeyFileIsBrowserFormatAndRecoverable(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link, keyPath := h.mustCreateRequest("")
	raw := readFile(keyPath)

	// Exactly the browser's keys, in JSON.stringify order (no note: omitted).
	keys := regexp.MustCompile(`"([A-Za-z]+)":`).FindAllStringSubmatch(string(raw), -1)
	var order []string
	for _, k := range keys {
		order = append(order, k[1])
	}
	if strings.Join(order, ",") != "v,id,privateKey,pqSeed,publicKey,manageToken,labelKey,label,createdAt,expiresAt" {
		t.Fatalf("key order %v", order)
	}
	var rec struct {
		V           float64 `json:"v"`
		ID          string  `json:"id"`
		PrivateKey  string  `json:"privateKey"`
		PQSeed      string  `json:"pqSeed"`
		PublicKey   string  `json:"publicKey"`
		ManageToken string  `json:"manageToken"`
		LabelKey    string  `json:"labelKey"`
		Label       string  `json:"label"`
		CreatedAt   string  `json:"createdAt"`
		ExpiresAt   string  `json:"expiresAt"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil || rec.V != 2 || rec.Label != "" {
		t.Fatalf("decode: %v %+v", err, rec)
	}
	if !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$`).MatchString(rec.CreatedAt) {
		t.Fatalf("createdAt %q is not toISOString", rec.CreatedAt)
	}
	if len(rec.ManageToken) < 16 {
		t.Fatal("manage token")
	}
	// An empty label is still sealed (the link carries its key).
	m := requestLinkRe.FindStringSubmatch(link)
	if len(m) != 5 || m[4] != rec.LabelKey {
		t.Fatalf("link %q", link)
	}

	if r := h.respond(link, "via the browser path"); r.code != 0 || !strings.Contains(r.stderr, "Label: (none)") {
		t.Fatalf("respond: %+v", r)
	}
	// What the browser's inbox does: GET the response with the token,
	// rebuild the private key from pkcs8 + seed, recover K, open the secret.
	b := func(s string) []byte {
		v, err := hushcrypto.DecodeB64Strict(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	priv, err := hushcrypto.NewRequestPrivateKey(b(rec.PrivateKey), b(rec.PQSeed))
	if err != nil || !bytes.Equal(priv.PublicKey(), b(rec.PublicKey)) {
		t.Fatalf("private parts do not rebuild the public key: %v", err)
	}
	var info requestResponseInfo
	getJSON(t, h.ts.URL+"/api/requests/"+rec.ID+"/response", map[string]string{"X-Request-Token": rec.ManageToken}, &info)
	k, err := hushcrypto.RecoverResponseKey(rec.ID, priv, b(*info.EphemeralPublicKey))
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, h.ts.URL+"/api/secrets/"+*info.SecretID+"/open", nil)
	req.Header.Set("X-Hush-Client", "1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var o openResp
	_ = json.NewDecoder(res.Body).Decode(&o)
	plain, _, err := hushcrypto.OpenEnvelope(b(o.Ciphertext), k, "")
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := hushcrypto.ParsePayload(plain); p == nil || p.(*hushcrypto.TextPayload).Text != "via the browser path" { //nolint:errcheck // a wrong type fails the test by panicking
		t.Fatalf("payload %s", plain)
	}
}

func getJSON(t *testing.T, u string, headers map[string]string, out any) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if err := json.NewDecoder(res.Body).Decode(out); err != nil {
		t.Fatal(err)
	}
}

func TestKeyFileRejectsDamagedOrForeignKeys(t *testing.T) {
	t.Parallel()

	f := loadBrowserFixture(t)
	var good map[string]any
	_ = json.Unmarshal([]byte(f.Export), &good)
	other, _ := hushcrypto.GenerateRequestKey(nil)
	otherPKCS8, _ := other.ECPKCS8()
	mutate := func(k string, v any) []byte {
		m := map[string]any{}
		for kk, vv := range good {
			m[kk] = vv
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return mustJSON(t, m)
	}
	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{"v1", mutate("v", 1), "old (v1"},
		{"v3", mutate("v", 3), "unsupported"},
		{"swapped EC half", mutate("privateKey", hushcrypto.B64.EncodeToString(otherPKCS8)), "do not match"},
		{"swapped PQ half", mutate("pqSeed", hushcrypto.B64.EncodeToString(other.PQSeed())), "do not match"},
		{"swapped public key", mutate("publicKey", hushcrypto.B64.EncodeToString(other.PublicKey())), "do not match"},
		{"short seed", mutate("pqSeed", "AAAA"), "damaged"},
		{"bad label key", mutate("labelKey", "AAAA"), "labelKey"},
		{"no token", mutate("manageToken", nil), "manageToken"},
		{"bad id", mutate("id", "../etc"), "request ID"},
		{"bad date", mutate("expiresAt", "soon"), "expiresAt"},
		{"not json", []byte("MIGHAgEAMBMG"), "not a Hush request key"},
	}
	for _, c := range cases {
		_, err := parseRequestRecord(c.raw)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		// Never echo key material.
		for _, s := range []string{fmt.Sprint(good["privateKey"]), fmt.Sprint(good["pqSeed"]), fmt.Sprint(good["manageToken"])} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error leaks key material", c.name)
			}
		}
	}
	// labelKey null (a label-less record): without it, nothing can answer
	// the request or verify its reply.
	if _, err := parseRequestRecord(mutate("labelKey", json.RawMessage("null"))); err == nil || !strings.Contains(err.Error(), "no label key") {
		t.Fatalf("labelKey null: %v", err)
	}

	// Through the CLI: exit 1 naming the file; group-readable files get a warning.
	h := newHarness(t, nil, nil)
	dir := t.TempDir()
	expectCode(t, h.request("", nil, "status", "--key", writeFile(t, dir, "v1.json", mutate("v", 1))), exitUsage, "v1.json: it is an old")
	expectCode(t, h.request("", nil, "status"), exitUsage, "--key FILE is required")
	loose := writeFile(t, dir, "loose.json", []byte(f.Export))
	if err := os.Chmod(loose, 0o644); err != nil { //nolint:gosec // G302: deliberately too open
		t.Fatal(err)
	}
	r := h.request("", nil, "status", "--key", loose)
	if !strings.Contains(r.stderr, "readable by other users") {
		t.Fatalf("%+v", r)
	}
}

func TestKeyOutIsNewPrivateAndExclusive(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	dir := t.TempDir()
	existing := writeFile(t, dir, "taken.json", []byte("precious"))
	expectCode(t, h.request("", nil, "create", "--key-out", existing), exitUsage, "already exists")
	expectCode(t, h.request("", nil, "create", "--key-out", "-"), exitUsage, "never written to stdout")
	expectCode(t, h.request("", nil, "create"), exitUsage, "--key-out FILE is required")
	// A symlink in place of the key file is never followed.
	target := filepath.Join(dir, "elsewhere.json")
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	expectCode(t, h.request("", nil, "create", "--key-out", link), exitUsage, "already exists")

	// A file appearing between the check and the create (a race) is not
	// replaced: the create is O_EXCL, and it happens before the request exists.
	racy := filepath.Join(dir, "racy.json")
	fs := filesFor(t)
	old := fs.openKeyOut
	fs.openKeyOut = func(p string) (*os.File, error) {
		if p == racy {
			_ = os.WriteFile(racy, []byte("planted"), 0o600)
		}
		return old(p)
	}
	expectCode(t, h.request("", nil, "create", "--key-out", racy), exitUsage, "cannot create")
	if b := readFile(racy); string(b) != "planted" || h.count("POST", "/api/requests") != 0 {
		t.Fatalf("racy file replaced or request created: %q", b)
	}

	// The real create: 0600 regardless of the umask's leniency.
	fresh := filepath.Join(dir, "fresh.json")
	if r := h.request("", nil, "create", "--key-out", fresh); r.code != 0 {
		t.Fatalf("%+v", r)
	}
	if st, err := os.Stat(fresh); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
}

// If the key file can't be written after the server created the request,
// the request is revoked again: nobody could ever open its reply.
func TestCreateRevokesWhenKeyFileFails(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	path := filepath.Join(t.TempDir(), "k.json")
	fs := filesFor(t)
	old := fs.openKeyOut
	fs.openKeyOut = func(p string) (*os.File, error) {
		f, err := old(p)
		if err != nil {
			return nil, err
		}
		_ = f.Close() // writes will fail
		return f, nil
	}
	expectCode(t, h.request("", nil, "create", "--key-out", path), exitUsage, "it was revoked again")
	if h.count("DELETE", "") != 1 {
		t.Fatal("not revoked")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial key file left behind")
	}
}

func TestRequestCreateValidation(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	dir := t.TempDir()
	k := func() string { return filepath.Join(t.TempDir(), "k.json") }
	expectCode(t, h.request("", nil, "create", "--key-out", k(), "--label", strings.Repeat("x", 101)), exitUsage, "at most 100")
	expectCode(t, h.request("", nil, "create", "--key-out", k(), "--label", "a\x1b[31m"), exitUsage, "control characters")
	expectCode(t, h.request("", nil, "create", "--key-out", k(), "--label", "a", "--label-file", "x"), exitUsage, "either --label or --label-file")
	expectCode(t, h.request("", nil, "create", "--key-out", k(), "--expires", "400d"), exitUsage, "not allowed by this server")
	expectCode(t, h.request("", nil, "create", "--key-out", k(), "--response-expires", "1.5h"), exitUsage, "whole numbers")
	expectCode(t, h.run("", nil, "request", "create", "--key-out", k()), exitUsage, "--url is required")
	expectCode(t, h.run("", nil, "request"), exitUsage, "usage: hush-cli request")
	expectCode(t, h.run("", nil, "request", "frob"), exitUsage, "unknown command")
	// --label on argv works but warns.
	r := h.request("", nil, "create", "--key-out", k(), "--label", "visible")
	if r.code != 0 || !strings.Contains(r.stderr, "--label on the command line") {
		t.Fatalf("%+v", r)
	}
	if h.count("POST", "/api/requests") != 1 {
		t.Fatal("invalid input reached the server")
	}

	noNotes := newHarness(t, func(c *config.Config) { c.Requests.MaxNoteLength = 0 }, nil)
	nf := writeFile(t, dir, "n.txt", []byte("note"))
	expectCode(t, noNotes.request("", nil, "create", "--key-out", k(), "--note-file", nf), exitUsage, "does not allow request notes")
	off := newHarness(t, func(c *config.Config) { c.Requests.Enabled = false }, nil)
	expectCode(t, off.request("", nil, "create", "--key-out", k()), exitUsage, "turned off")
}

// ---- responder refusals ----

func TestRespondRefusesUnverifiedRequests(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link, _ := h.mustCreateRequest("real label", "--note-file", writeFile(t, t.TempDir(), "n", []byte("real note")))
	m := requestLinkRe.FindStringSubmatch(link)
	base := m[1] + "/r/" + m[2] + "#"
	otherKey := hushcrypto.B64.EncodeToString(hushcrypto.NewLinkKey())
	other, _ := hushcrypto.GenerateRequestKey(nil)
	posts := func() int { return h.count("POST", "/response") }

	refuse := func(name string, r result, code int, want string) {
		t.Helper()
		if r.code != code || !strings.Contains(r.stderr, want) || strings.Contains(r.stderr, "Label:") || strings.Contains(r.stderr, "real label") {
			t.Fatalf("%s: want exit %d with %q and no label shown, got %+v", name, code, want, r)
		}
		if posts() != 0 {
			t.Fatalf("%s: a reply was sent", name)
		}
	}
	// Link problems are caught before any network call.
	before := len(h.requests())
	refuse("no label key", h.respond(base+m[3], "x"), exitUsage, "lacks the label key")
	refuse("empty label key", h.respond(base+m[3]+".", "x"), exitUsage, "lacks the label key")
	refuse("no fingerprint", h.respond(m[1]+"/r/"+m[2], "x"), exitUsage, "fingerprint")
	refuse("legacy link", h.respond(base+"0123456789abcdef0123456789abcdef.x", "x"), exitUsage, "older Hush version")
	refuse("secret link", h.respond(m[1]+"/s/"+m[2]+"#k", "x"), exitUsage, "not a request link")
	if len(h.requests()) != before {
		t.Fatal("network used for a broken link")
	}
	// Fingerprint of a different key.
	refuse("fingerprint mismatch", h.respond(base+hushcrypto.Fingerprint(other.PublicKey())+"."+m[4], "x"), exitCrypto, "does not match the fingerprint")
	// Fingerprint off by one character.
	// Swap the first character for another base64url letter: flipping a bit
	// of an arbitrary character could yield a non-alphabet byte or, in the
	// last character, only non-canonical padding bits (a malformed link,
	// not a mismatch), which made this check flaky.
	fp := []byte(m[3])
	if fp[0] == 'A' {
		fp[0] = 'B'
	} else {
		fp[0] = 'A'
	}
	refuse("fingerprint one char off", h.respond(base+string(fp)+"."+m[4], "x"), exitCrypto, "does not match the fingerprint")
	// Wrong label key: its reply token is wrong too, so the server answers
	// as for an unknown request (it can't tell the two apart).
	refuse("wrong label key", h.respond(base+m[3]+"."+otherKey, "x"), exitClosed, "the link is damaged")

	// A server swapping the key, the label, the note, or the ID (through a
	// patching proxy in front of a fresh server each time).
	swapLabel, _, _ := sealRequestTexts("send it to evil@example.com", "", hushcrypto.NewLinkKey())
	_, swapNote, _ := sealRequestTexts("x", "other", hushcrypto.NewLinkKey())
	for _, c := range []struct {
		name  string
		patch func(m map[string]any)
		code  int
		want  string
	}{
		{"server swaps the public key", func(m map[string]any) { m["publicKey"] = hushcrypto.B64.EncodeToString(other.PublicKey()) }, exitCrypto, "does not match the fingerprint"},
		{"server swaps the label", func(m map[string]any) { m["label"] = swapLabel }, exitCrypto, "does not decrypt"},
		{"server swaps the note", func(m map[string]any) { m["note"] = swapNote }, exitCrypto, "does not decrypt"},
		{"server swaps label and note", func(m map[string]any) { m["label"], m["note"] = m["note"], m["label"] }, exitCrypto, "does not decrypt"},
		{"server sends the note as the label", func(m map[string]any) { m["label"] = m["note"]; delete(m, "note") }, exitCrypto, "does not decrypt"},
		{"server drops the note", func(m map[string]any) { delete(m, "note") }, exitCrypto, "does not decrypt"},
		{"server empties the note", func(m map[string]any) { m["note"] = "" }, exitCrypto, "does not decrypt"},
		{"server strips the label", func(m map[string]any) { m["label"] = "" }, exitCrypto, "does not decrypt"},
		{"server garbles the label", func(m map[string]any) { m["label"] = "!!" }, exitCrypto, "does not decrypt"},
		{"server answers for another request", func(m map[string]any) { m["id"] = "SomeOtherId1" }, exitCrypto, "different request"},
		{"server drops keyVersion", func(m map[string]any) { delete(m, "keyVersion") }, exitServer, "key version"},
	} {
		th := newHarness(t, nil, nil)
		tl, tk := th.mustCreateRequest("real label", "--note-file", writeFile(t, t.TempDir(), "n", []byte("real note")))
		tid := loadRec(t, tk).ID
		proxy := httptest.NewServer(jsonPatch("/api/requests/"+tid, c.patch)(proxyTo(th.ts.URL)))
		t.Cleanup(proxy.Close)
		pl := strings.Replace(tl, th.ts.URL, proxy.URL, 1)
		r := runCLI(t, t.TempDir(), pl+"\nx", nil, "respond", "-")
		if r.code != c.code || !strings.Contains(r.stderr, c.want) || strings.Contains(r.stderr, "real label") || strings.Contains(r.stderr, "Label:") {
			t.Fatalf("%s: %+v", c.name, r)
		}
		if th.count("POST", "/response") != 0 {
			t.Fatalf("%s: reply sent", c.name)
		}
	}
	// A note added to a note-less request (by the server) is refused as well.
	th := newHarness(t, nil, nil)
	tl, tk := th.mustCreateRequest("label only")
	tid := loadRec(t, tk).ID
	proxy := httptest.NewServer(jsonPatch("/api/requests/"+tid, func(m map[string]any) { m["note"] = swapNote })(proxyTo(th.ts.URL)))
	t.Cleanup(proxy.Close)
	r := runCLI(t, t.TempDir(), strings.Replace(tl, th.ts.URL, proxy.URL, 1)+"\nx", nil, "respond", "-")
	expectCode(t, r, exitCrypto, "does not decrypt")

	// Even a note sealed with the request's own label key: the label says there is none.
	th2 := newHarness(t, nil, nil)
	tl2, tk2 := th2.mustCreateRequest("label only")
	rec2 := loadRec(t, tk2)
	lk2, err := hushcrypto.DecodeB64Strict(rec2.LabelKey)
	if err != nil {
		t.Fatal(err)
	}
	_, ownNote, err := sealRequestTexts("x", "added with the right key", lk2)
	if err != nil {
		t.Fatal(err)
	}
	proxy2 := httptest.NewServer(jsonPatch("/api/requests/"+rec2.ID, func(m map[string]any) { m["note"] = ownNote })(proxyTo(th2.ts.URL)))
	t.Cleanup(proxy2.Close)
	r = runCLI(t, t.TempDir(), strings.Replace(tl2, th2.ts.URL, proxy2.URL, 1)+"\nx", nil, "respond", "-")
	expectCode(t, r, exitCrypto, "does not decrypt")
	if th2.count("POST", "/response") != 0 {
		t.Fatal("reply sent to a request with an added note")
	}
}

func TestRespondLinkSources(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link, _ := h.mustCreateRequest("l")
	// argv: works, with a warning (the label key is in it).
	r := h.run("from argv", nil, "respond", link)
	if r.code != 0 || !strings.Contains(r.stderr, "link on the command line") {
		t.Fatalf("%+v", r)
	}
	link2, _ := h.mustCreateRequest("l")
	if r2 := h.run("from env", map[string]string{"HUSH_LINK": link2}, "respond"); r2.code != 0 || strings.Contains(r2.stderr, "warning") {
		t.Fatalf("HUSH_LINK: %+v", r2)
	}
	expectCode(t, h.run("", nil, "respond"), exitUsage, "HUSH_LINK")
	expectCode(t, h.run("", nil, "respond", "-"), exitUsage, "no link on stdin")
	link3, _ := h.mustCreateRequest("l")
	expectCode(t, h.respond(link3, ""), exitUsage, "nothing to send")
	expectCode(t, h.respond(link3, "\xff\xfe"), exitUsage, "not UTF-8")
	// Errors never repeat the fragment.
	m := requestLinkRe.FindStringSubmatch(link3)
	r = h.run("x", nil, "respond", "ftp://x/r/"+m[2]+"#"+m[3]+"."+m[4])
	if r.code != exitUsage || strings.Contains(r.stderr, m[4]) {
		t.Fatalf("%+v", r)
	}
}

// ---- races, retries and the never-retried POST ----

func TestRespondKeyChangedIsExplainedNotRetried(t *testing.T) {
	t.Parallel()

	var (
		mu      sync.Mutex
		keyPath string
		h       *harness
		posts   atomic.Int32
	)
	h = newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/response") && posts.Add(1) == 1 {
				// The requester rotates between the responder's fetch and its reply.
				mu.Lock()
				kp := keyPath
				mu.Unlock()
				var out, errb bytes.Buffer
				e := env{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, getenv: func(string) string { return "" },
					homeDir: func() (string, error) { return t.TempDir(), nil }}
				if code := run(r.Context(), []string{"request", "rotate", "--url", "http://" + r.Host, "--key", kp}, e); code != 0 {
					t.Errorf("rotate in race: %d %s", code, errb.String())
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	link, kp := h.mustCreateRequest("race")
	mu.Lock()
	keyPath = kp
	mu.Unlock()
	r := h.respond(link, "too late", "--retry")
	expectCode(t, r, exitClosed, "replaced their key")
	if posts.Load() != 1 {
		t.Fatalf("POST sent %d times", posts.Load())
	}
	// The request is still open and answerable through the new link only.
	expectCode(t, h.request("", nil, "status", "--key", kp), 0, "")
	expectCode(t, h.respond(link, "old link"), exitCrypto, "does not match the fingerprint")
}

func TestRespondGetIsRetriedPostIsNot(t *testing.T) {
	t.Parallel()

	sleeps := fakeSleep(t)
	var gets atomic.Int32
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/requests/") && !strings.HasSuffix(r.URL.Path, "/response") {
				if gets.Add(1) <= 2 {
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"error":"storage busy","code":"unavailable"}`))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	link, keyPath := h.mustCreateRequest("retry me")
	if r := h.respond(link, "eventually"); r.code != 0 {
		t.Fatalf("503, 503, 200 on the request fetch should succeed: %+v", r)
	}
	if gets.Load() != 3 || len(sleeps()) != 2 || sleeps()[0] != time.Second {
		t.Fatalf("gets %d sleeps %v", gets.Load(), sleeps())
	}
	if r := h.request("", nil, "fetch", "--key", keyPath); r.stdout != "eventually" {
		t.Fatalf("%+v", r)
	}
}

func failPosts(mode string, count *atomic.Int32) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/response") {
				n := count.Add(1)
				switch {
				case mode == "503" || (mode == "503-once" && n == 1):
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"error":"the outcome of this request is unknown","code":"outcome_unknown"}`))
					return
				case mode == "landed-then-502" && n == 1:
					next.ServeHTTP(httptest.NewRecorder(), r) // the reply is stored...
					w.WriteHeader(http.StatusBadGateway)      // ...but the answer is lost
					return
				case mode == "400":
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"nope","code":"bad_request"}`))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func TestRespondPostIsNeverRetriedAutomatically(t *testing.T) {
	t.Parallel()

	sleeps := fakeSleep(t)
	var n atomic.Int32
	h := newHarness(t, nil, failPosts("503-once", &n))
	link, keyPath := h.mustCreateRequest("x")
	r := h.respond(link, "secret")
	expectCode(t, r, exitServer, "may or may not have arrived")
	if !strings.Contains(r.stderr, "--retry") || n.Load() != 1 || len(sleeps()) != 0 {
		t.Fatalf("posts %d sleeps %v: %+v", n.Load(), sleeps(), r)
	}
	// Still open: the requester has nothing yet.
	expectCode(t, h.request("", nil, "fetch", "--key", keyPath), exitPending, "no reply yet")
}

func TestRespondManualRetry(t *testing.T) {
	t.Parallel()

	// Unknown outcome, request still open: the same encrypted reply is sent once more.
	var n atomic.Int32
	var bodies []string
	var mu sync.Mutex
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		inner := failPosts("503-once", &n)(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/response") {
				b, _ := io.ReadAll(r.Body)
				mu.Lock()
				bodies = append(bodies, string(b))
				mu.Unlock()
				r.Body = io.NopCloser(bytes.NewReader(b))
			}
			inner.ServeHTTP(w, r)
		})
	})
	link, keyPath := h.mustCreateRequest("x")
	r := h.respond(link, "second time lucky", "--retry")
	if r.code != 0 || !strings.Contains(r.stderr, "still open") || n.Load() != 2 {
		t.Fatalf("posts %d: %+v", n.Load(), r)
	}
	if bodies[0] != bodies[1] {
		t.Fatal("the retry re-encrypted instead of resending the same reply")
	}
	if fr := h.request("", nil, "fetch", "--key", keyPath); fr.stdout != "second time lucky" {
		t.Fatalf("%+v", fr)
	}

	// Unknown outcome, but it landed: the request is fulfilled, nothing is resent.
	var m atomic.Int32
	h2 := newHarness(t, nil, failPosts("landed-then-502", &m))
	link2, keyPath2 := h2.mustCreateRequest("x")
	expectCode(t, h2.respond(link2, "landed", "--retry"), exitServer, "most likely by this reply")
	if m.Load() != 1 {
		t.Fatalf("posts %d", m.Load())
	}
	if fr := h2.request("", nil, "fetch", "--key", keyPath2); fr.stdout != "landed" {
		t.Fatalf("%+v", fr)
	}

	// Two unknown outcomes: one retry only.
	var k atomic.Int32
	h3 := newHarness(t, nil, failPosts("503", &k))
	link3, _ := h3.mustCreateRequest("x")
	expectCode(t, h3.respond(link3, "x", "--retry"), exitServer, "it was not resent")
	if k.Load() != 2 {
		t.Fatalf("posts %d", k.Load())
	}

	// A definite answer (4xx) is never retried, even with --retry.
	var j atomic.Int32
	h4 := newHarness(t, nil, failPosts("400", &j))
	link4, _ := h4.mustCreateRequest("x")
	expectCode(t, h4.respond(link4, "x", "--retry"), exitServer, "nope")
	if j.Load() != 1 {
		t.Fatalf("posts %d", j.Load())
	}
}

// ---- rotate ----

func TestRotateWritesKeyBeforePut(t *testing.T) {
	t.Parallel()

	var keyPath atomic.Value
	var checked atomic.Int32
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/key") {
				var body struct {
					PublicKey string `json:"publicKey"`
				}
				b, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(b, &body)
				r.Body = io.NopCloser(bytes.NewReader(b))
				// When the server hears of the new key, the file already holds it.
				kp, _ := keyPath.Load().(string)
				raw := readFile(kp)
				rec, err := parseRequestRecord(raw)
				if err != nil || rec.PublicKey != body.PublicKey {
					t.Errorf("PUT before the new key was on disk: %v", err)
				}
				checked.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	})
	oldLink, kp := h.mustCreateRequest("rotating")
	keyPath.Store(kp)
	before := loadRec(t, kp)
	r := h.request("", nil, "rotate", "--key", kp)
	if r.code != 0 || checked.Load() != 1 {
		t.Fatalf("rotate: %+v", r)
	}
	newLink := strings.TrimSpace(r.stdout)
	after := loadRec(t, kp)
	if newLink == oldLink || after.PublicKey == before.PublicKey || after.ManageToken != before.ManageToken || after.LabelKey != before.LabelKey ||
		!strings.HasSuffix(newLink, hushcrypto.Fingerprint(after.pub)+"."+after.LabelKey) {
		t.Fatalf("new link %q", newLink)
	}
	if st, _ := os.Stat(kp); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	noKeyMaterial(t, before, r)
	noKeyMaterial(t, after, r)
	// No temp files left next to the key.
	if entries, _ := os.ReadDir(filepath.Dir(kp)); len(entries) != 2 { // req.json + label.txt
		t.Fatalf("leftovers: %v", entries)
	}
	expectCode(t, h.respond(oldLink, "x"), exitCrypto, "does not match the fingerprint")
	if rr := h.respond(newLink, "after rotation"); rr.code != 0 {
		t.Fatalf("%+v", rr)
	}
	if fr := h.request("", nil, "fetch", "--key", kp); fr.stdout != "after rotation" {
		t.Fatalf("%+v", fr)
	}
	// Not open any more: rotation is refused and the key file restored.
	settled := readFile(kp)
	expectCode(t, h.request("", nil, "rotate", "--key", kp), exitServer, "no longer open")
	if now := readFile(kp); !bytes.Equal(now, settled) {
		t.Fatal("key file not restored")
	}
}

func TestRotateRestoresOnFailure(t *testing.T) {
	t.Parallel()

	putMode := ""
	getFails := false
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/key") {
				switch putMode {
				case "500":
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"boom","code":"internal"}`))
					return
				case "landed-then-502":
					next.ServeHTTP(httptest.NewRecorder(), r)
					w.WriteHeader(http.StatusBadGateway)
					return
				case "lost":
					w.WriteHeader(http.StatusBadGateway)
					return
				}
			}
			if getFails && r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/requests/") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	link, kp := h.mustCreateRequest("restore me")
	// Store it in the browser's export layout, to check the restore is byte-exact.
	var m map[string]any
	raw := readFile(kp)
	_ = json.Unmarshal(raw, &m)
	pretty, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, pretty, 0o600); err != nil {
		t.Fatal(err)
	}

	putMode = "500"
	expectCode(t, h.request("", nil, "rotate", "--key", kp), exitServer, "the old key and link still work")
	if got := readFile(kp); !bytes.Equal(got, pretty) {
		t.Fatal("key file not restored byte for byte")
	}
	if r := h.respond(link, "old link still fine"); r.code != 0 {
		t.Fatalf("%+v", r)
	}

	// The PUT landed but its answer was lost: the server has the new key, so it is kept.
	h2link, kp2 := h.mustCreateRequest("lost answer")
	putMode = "landed-then-502"
	r := h.request("", nil, "rotate", "--key", kp2)
	if r.code != 0 || !strings.Contains(r.stderr, "answer was lost") {
		t.Fatalf("%+v", r)
	}
	if strings.TrimSpace(r.stdout) == h2link {
		t.Fatal("old link printed")
	}

	// Unknown outcome and the server can't be asked: the old key is restored,
	// and the new one is kept aside so a reply to either can be opened.
	_, kp3 := h.mustCreateRequest("unknown")
	old3 := readFile(kp3)
	putMode, getFails = "lost", true
	expectCode(t, h.request("", nil, "rotate", "--key", kp3), exitServer, "unclear whether the server took the new key")
	if got := readFile(kp3); !bytes.Equal(got, old3) {
		t.Fatal("not restored")
	}
	aside := loadRec(t, kp3+".1")
	if aside.PublicKey == loadRec(t, kp3).PublicKey {
		t.Fatal("aside file holds the old key")
	}
	if st, _ := os.Stat(kp3 + ".1"); st.Mode().Perm() != 0o600 {
		t.Fatalf("aside mode %v", st.Mode())
	}

	// The key file can't be replaced: nothing is sent.
	putMode, getFails = "", false
	_, kp4 := h.mustCreateRequest("readonly dir")
	filesFor(t).rename = func(string, string) error { return errors.New("read-only file system") }
	puts := h.count("PUT", "/key")
	expectCode(t, h.request("", nil, "rotate", "--key", kp4), exitUsage, "nothing was changed")
	if h.count("PUT", "/key") != puts {
		t.Fatal("PUT sent although the new key was not stored")
	}
}

// ---- status, wait, revoke ----

// fakeClock gives t a clock whose sleep advances its now() instead of waiting.
func fakeClock(t *testing.T, onSleep func(n int)) *atomic.Int32 {
	var mu sync.Mutex
	cur := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	var n atomic.Int32
	k := realClock
	k.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	k.sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
		k := int(n.Add(1))
		if onSleep != nil {
			onSleep(k)
		}
		return ctx.Err()
	}
	seamsFor(t).clk = &k
	return &n
}

func TestStatusWait(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link, kp := h.mustCreateRequest("waiting")

	// Timeout: exit 5, still open.
	sleeps := fakeClock(t, nil)
	r := h.request("", nil, "status", "--key", kp, "--wait", "--interval", "10s", "--timeout", "35s")
	expectCode(t, r, exitPending, "no reply within 35s")
	if r.stdout != "status: open\n" || sleeps.Load() != 3 {
		t.Fatalf("sleeps %d: %+v", sleeps.Load(), r)
	}
	// --timeout also takes days.
	expectCode(t, h.request("", nil, "status", "--key", kp, "--wait", "--timeout", "1d", "--interval", "12h"), exitPending, "no reply within 24h0m0s")

	// A reply arrives during the wait: exit 0.
	fakeClock(t, func(n int) {
		if n == 2 {
			if rr := h.respond(link, "arrived"); rr.code != 0 {
				t.Errorf("%+v", rr)
			}
		}
	})
	r = h.request("", nil, "status", "--key", kp, "--wait")
	if r.code != 0 || !strings.Contains(r.stdout, "status: fulfilled") {
		t.Fatalf("%+v", r)
	}
	expectCode(t, h.request("", nil, "status", "--key", kp, "--interval", "5s"), exitUsage, "only applies with --wait")
	expectCode(t, h.request("", nil, "status", "--key", kp, "--wait", "--interval", "1ms"), exitUsage, "at least")
	expectCode(t, h.request("", nil, "status", "--key", kp, "--wait", "--timeout", "soon"), exitUsage, "--timeout must be a duration")

	// Revoked while waiting: exit 4 at once.
	_, kp2 := h.mustCreateRequest("to revoke")
	rv := h.request("", nil, "revoke", "--key", kp2)
	if rv.code != 0 || !loadRec(t, kp2).Cancelled {
		t.Fatalf("revoke: %+v", rv)
	}
	expectCode(t, h.request("", nil, "status", "--key", kp2, "--wait"), exitClosed, "is cancelled")
	expectCode(t, h.request("", nil, "fetch", "--key", kp2), exitClosed, "cancelled")
	if r := h.request("", nil, "revoke", "--key", kp2); r.code != 0 || !strings.Contains(r.stderr, "already revoked") {
		t.Fatalf("second revoke: %+v", r)
	}
	if h.count("DELETE", "") != 2 {
		t.Fatal("revoke retried")
	}
}

func TestStatusWaitSurvivesServerHiccups(t *testing.T) {
	t.Parallel()

	fakeSleep(t)
	var n atomic.Int32
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/response") && n.Add(1) <= 4 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	link, kp := h.mustCreateRequest("hiccup")
	if rr := h.respond(link, "x"); rr.code != 0 {
		t.Fatal(rr)
	}
	r := h.request("", nil, "status", "--key", kp, "--wait")
	if r.code != 0 || !strings.Contains(r.stderr, "still waiting") || !strings.Contains(r.stdout, "fulfilled") {
		t.Fatalf("%+v", r)
	}
	// Without --wait the error is reported.
	n.Store(0)
	expectCode(t, h.request("", nil, "status", "--key", kp), exitServer, "502")

	// A definite answer (4xx) ends the wait at once instead of polling forever.
	var bad atomic.Int32
	h2 := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/response") {
				bad.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"bad token header","code":"bad_request"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	_, kp2 := h2.mustCreateRequest("x")
	expectCode(t, h2.request("", nil, "status", "--key", kp2, "--wait"), exitServer, "bad token header")
	if bad.Load() != 1 {
		t.Fatalf("polled %d times", bad.Load())
	}
}

func TestStatusOfUnknownRequest(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	_, kp := h.mustCreateRequest("x")
	other := newHarness(t, nil, nil)
	expectCode(t, other.request("", nil, "status", "--key", kp), exitClosed, "does not know this request")
	expectCode(t, other.request("", nil, "revoke", "--key", kp), exitClosed, "does not know this request")
}

func TestHelpDocumentsRequests(t *testing.T) {
	t.Parallel()

	r := runCLI(t, t.TempDir(), "", nil, "--help")
	for _, want := range []string{"request create", "request status", "request fetch", "request revoke", "request rotate", "respond LINK",
		"--key-out", "--label-file", "--retry", "browser's\n                       export", "4 request closed", "5 no reply yet"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("help lacks %q", want)
		}
	}
}

// ---- request texts: field binding and browser interop (DESIGN §1.4) ----

// The CLI writes the same payload bytes as the web's sealRequestTexts, and
// opening checks each text's field and the label's note flag.
func TestRequestTextsBoundToTheirField(t *testing.T) {
	t.Parallel()

	lk := hushcrypto.NewLinkKey()
	label, note, err := sealRequestTexts("the label ✓", "the \"note\"\n", lk)
	if err != nil {
		t.Fatal(err)
	}
	plain := func(ct string) string {
		t.Helper()
		env, derr := hushcrypto.DecodeB64Strict(ct)
		if derr != nil {
			t.Fatal(derr)
		}
		p, _, oerr := hushcrypto.OpenEnvelope(env, lk, "")
		if oerr != nil {
			t.Fatal(oerr)
		}
		return string(p)
	}
	if got := plain(label); got != `{"v":1,"type":"text","text":"the label ✓","field":"label","hasNote":true}` {
		t.Fatalf("label payload %s", got)
	}
	if got := plain(note); got != `{"v":1,"type":"text","text":"the \"note\"\n","field":"note"}` {
		t.Fatalf("note payload %s", got)
	}
	if l, n, oerr := openSealedRequestTexts(label, note, lk); oerr != nil || l != "the label ✓" || n != "the \"note\"\n" {
		t.Fatalf("open: %q %q %v", l, n, oerr)
	}
	bare, none, err := sealRequestTexts("", "", lk)
	if err != nil || none != "" || !strings.Contains(plain(bare), `"hasNote":false`) {
		t.Fatalf("empty: %q %q %v", bare, none, err)
	}
	if l, n, err := openSealedRequestTexts(bare, "", lk); err != nil || l != "" || n != "" {
		t.Fatalf("open empty: %q %q %v", l, n, err)
	}
	// Unbound (pre-binding) and foreign payloads under the right key.
	seal := func(payload string) string {
		env, _, err := hushcrypto.SealEnvelope([]byte(payload), lk, "")
		if err != nil {
			t.Fatal(err)
		}
		return hushcrypto.B64.EncodeToString(env)
	}
	for name, c := range map[string][2]string{
		"swapped":                 {note, label},
		"note sent as label":      {note, ""},
		"label sent twice":        {label, label},
		"note dropped":            {label, ""},
		"note added":              {bare, note},
		"no label":                {"", note},
		"unbound label":           {seal(`{"v":1,"type":"text","text":"old"}`), ""},
		"label without hasNote":   {seal(`{"v":1,"type":"text","text":"x","field":"label"}`), ""},
		"hasNote not a bool":      {seal(`{"v":1,"type":"text","text":"x","field":"label","hasNote":"no"}`), ""},
		"file payload as label":   {seal(`{"v":1,"type":"file","name":"a","mime":"b","size":0,"chunkSize":1,"nonce":"AAAAAAAAAAA","field":"label","hasNote":false}`), ""},
		"label under another key": {func() string { l, _, _ := sealRequestTexts("x", "", hushcrypto.NewLinkKey()); return l }(), ""},
	} {
		if _, _, err := openSealedRequestTexts(c[0], c[1], lk); !errors.Is(err, errRequestTexts) {
			t.Errorf("%s: want errRequestTexts, got %v", name, err)
		}
	}
}

// cliRequestTexts is testdata/cli-request-texts.json: a label and note sealed
// by the CLI, which the web's tests open (web/src/crypto/crypto.edge.test.ts).
type cliRequestTexts struct {
	LabelKey  string `json:"labelKey"`
	Label     string `json:"label"`
	Note      string `json:"note"`
	LabelText string `json:"labelText"`
	NoteText  string `json:"noteText"`
	// The CLI's reply token and verifier for labelKey, and a reply sealed by
	// the CLI's respond code to the browser fixture's request
	// (browser-request-v2.json), which the web opens with that export's keys.
	ReplyToken    string       `json:"replyToken"`
	ReplyVerifier string       `json:"replyVerifier"`
	Reply         fixtureReply `json:"reply"`
}

// The CLI-sealed fixture still opens here. Regenerate it (after
// browser-request-v2.json, whose request its reply answers) with
// HUSH_UPDATE_CLI_FIXTURES=1 go test -run TestCLIRequestTextsFixture ./cmd/hush-cli
func TestCLIRequestTextsFixture(t *testing.T) {
	t.Parallel()

	path := filepath.Join(pkgDir, "testdata", "cli-request-texts.json")
	browser := loadBrowserFixture(t)
	brec, err := parseRequestRecord([]byte(browser.Export))
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("HUSH_UPDATE_CLI_FIXTURES") == "1" {
		lk := hushcrypto.NewLinkKey()
		f := cliRequestTexts{LabelKey: hushcrypto.B64.EncodeToString(lk), LabelText: "Database password for ticket #4711 — «prod» ✓", NoteText: "Please send the read-only one.\nThanks!"}
		if f.Label, f.Note, err = sealRequestTexts(f.LabelText, f.NoteText, lk); err != nil {
			t.Fatal(err)
		}
		tok, terr := hushcrypto.ReplyToken(lk)
		if terr != nil {
			t.Fatal(terr)
		}
		f.ReplyToken, f.ReplyVerifier = hushcrypto.B64.EncodeToString(tok), hushcrypto.B64.EncodeToString(hushcrypto.ReplyVerifier(tok))
		// A reply to the browser's request, sealed by the respond command's own code.
		f.Reply.Text = "Reply sealed by hush-cli — «ok» ✓\n"
		sr, serr := sealReply(env{stdin: strings.NewReader(f.Reply.Text), stderr: io.Discard, isTTY: func(io.Reader) bool { return false }},
			serverConfig{}, requestLinkParts{id: brec.ID, labelKey: brec.labelKey}, brec.pub, 1, nil, "")
		if serr != nil {
			t.Fatal(serr)
		}
		f.Reply.Ciphertext, f.Reply.ResponseKeyMaterial = sr.body.Ciphertext, sr.body.EphemeralPublicKey
		data, merr := json.MarshalIndent(f, "", "  ")
		if merr != nil {
			t.Fatal(merr)
		}
		if werr := os.WriteFile(path, append(data, '\n'), 0o600); werr != nil {
			t.Fatal(werr)
		}
	}
	raw, err := os.ReadFile(filepath.Join(pkgDir, "testdata", "cli-request-texts.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f cliRequestTexts
	if err = json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	lk, err := hushcrypto.DecodeB64Strict(f.LabelKey)
	if err != nil {
		t.Fatal(err)
	}
	if l, n, err := openSealedRequestTexts(f.Label, f.Note, lk); err != nil || l != f.LabelText || n != f.NoteText {
		t.Fatalf("fixture: %q %q %v", l, n, err)
	}
	tok, _ := hushcrypto.ReplyToken(lk)
	if hushcrypto.B64.EncodeToString(tok) != f.ReplyToken || hushcrypto.B64.EncodeToString(hushcrypto.ReplyVerifier(tok)) != f.ReplyVerifier {
		t.Fatal("reply token or verifier differs from the fixture")
	}
	if got := openFixtureReply(t, brec, f.Reply); got != f.Reply.Text {
		t.Fatalf("CLI reply: %q", got)
	}
}

// openFixtureReply opens a sealed reply with a request record's keys and
// checks its MAC, as `request fetch` does (and the web's inbox).
func openFixtureReply(t *testing.T, rec *requestRecord, r fixtureReply) string {
	t.Helper()
	material, err := hushcrypto.DecodeB64Strict(r.ResponseKeyMaterial)
	if err != nil {
		t.Fatal(err)
	}
	envlp, err := hushcrypto.DecodeB64Strict(r.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	k, err := hushcrypto.RecoverResponseKey(rec.ID, rec.priv, material)
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := hushcrypto.OpenEnvelope(envlp, k, "")
	if err != nil {
		t.Fatal(err)
	}
	p, err := hushcrypto.ParsePayload(plain)
	if err != nil {
		t.Fatal(err)
	}
	tp, ok := p.(*hushcrypto.TextPayload)
	if !ok {
		t.Fatalf("reply payload %T", p)
	}
	if err := hushcrypto.VerifyReplyMAC(rec.labelKey, rec.ID, material, tp.ReplyMAC); err != nil {
		t.Fatalf("reply MAC: %v", err)
	}
	if err := hushcrypto.VerifyReplyMAC(rec.labelKey, rec.ID+"x", material, tp.ReplyMAC); err == nil {
		t.Fatal("MAC verified for another request")
	}
	return tp.Text
}

// The browser's fixture: the CLI derives the same reply token and verifier
// from the export's label key, and a reply the web sealed opens with a valid
// MAC (the browser → CLI direction of cli-request-texts.json's reply).
func TestBrowserReplyAuthFixture(t *testing.T) {
	t.Parallel()

	f := loadBrowserFixture(t)
	rec, err := parseRequestRecord([]byte(f.Export))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := hushcrypto.ReplyToken(rec.labelKey)
	if err != nil {
		t.Fatal(err)
	}
	if hushcrypto.B64.EncodeToString(tok) != f.ReplyToken || hushcrypto.B64.EncodeToString(hushcrypto.ReplyVerifier(tok)) != f.ReplyVerifier {
		t.Fatalf("reply token/verifier differ from the browser's: %+v", f)
	}
	if got := openFixtureReply(t, rec, f.Reply); got != f.Reply.Text || !strings.Contains(got, "browser") {
		t.Fatalf("browser reply: %q", got)
	}
}

// The follow-up command suggested by `request status` names the server the
// user passed with --url: key files name no server, so a bare
// `request fetch --key FILE` fails without HUSH_URL or a config file.
func TestStatusFetchHintRepeatsURL(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link, keyPath := h.mustCreateRequest("a password please")
	if r := h.respond(link, "the reply"); r.code != 0 {
		t.Fatalf("respond: %+v", r)
	}
	r := h.request("", nil, "status", "--key", keyPath)
	want := "hush-cli request fetch --url " + h.ts.URL + " --key " + keyPath
	if r.code != 0 || !strings.Contains(r.stderr, want) {
		t.Fatalf("status hint: want %q in %+v", want, r)
	}
}
