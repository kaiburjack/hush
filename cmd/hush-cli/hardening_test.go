package main

// Regression tests for the review3 findings (CLI side). Each test names the
// finding it covers.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
)

// craftFile creates a file secret with arbitrary (possibly hostile) metadata
// and stream through the real API, as a malicious sender could.
func craftFile(t *testing.T, h *harness, meta hushcrypto.FilePayload, stream []byte, oneTime bool) (link string, keys hushcrypto.Keys) {
	t.Helper()
	key := hushcrypto.NewLinkKey()
	p, err := meta.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	env, keys, err := hushcrypto.SealEnvelope(p, key, "")
	if err != nil {
		t.Fatal(err)
	}
	if stream == nil {
		var enc bytes.Buffer
		if err := hushcrypto.EncryptStream(&enc, bytes.NewReader(make([]byte, meta.Size)), meta.Size, keys.File, meta.Nonce, meta.ChunkSize); err != nil {
			t.Fatal(err)
		}
		stream = enc.Bytes()
	}
	c, _ := newClient(h.ts.URL, "")
	var res createSecretResp
	if err := c.call(context.Background(), request{method: "POST", path: "/api/secrets", json: createSecretReq{
		Ciphertext: hushcrypto.B64.EncodeToString(env), ExpiresIn: 3600, OneTime: oneTime, HasFile: true, FileSize: int64(len(stream)),
	}}, &res); err != nil {
		t.Fatal(err)
	}
	if err := c.call(context.Background(), request{method: "PUT", path: "/api/secrets/" + res.ID + "/file", body: bytes.NewReader(stream),
		length: int64(len(stream)), headers: map[string]string{"X-Upload-Token": *res.UploadToken}}, nil); err != nil {
		t.Fatal(err)
	}
	return h.ts.URL + "/s/" + res.ID + "#" + hushcrypto.B64.EncodeToString(key), keys
}

func encryptWith(t *testing.T, keys hushcrypto.Keys, meta hushcrypto.FilePayload, plain []byte) []byte {
	t.Helper()
	var enc bytes.Buffer
	if err := hushcrypto.EncryptStream(&enc, bytes.NewReader(plain), int64(len(plain)), keys.File, meta.Nonce, meta.ChunkSize); err != nil {
		t.Fatal(err)
	}
	return enc.Bytes()
}

func craftMeta(name, note string, size int64) hushcrypto.FilePayload {
	return hushcrypto.FilePayload{Name: name, Mime: "application/octet-stream", Size: size, ChunkSize: hushcrypto.DefaultChunkSize, Nonce: hushcrypto.NewFileNonce(), Note: note}
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

// ---- M3: config/env tokens only go to the configured server ----

func TestSendTokenOnlyToConfiguredOrigin(t *testing.T) {
	t.Parallel()

	var seen atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); a != "" {
			seen.Store(a)
		}
		w.WriteHeader(500)
	}))
	defer other.Close()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".config", "hush"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(home, ".config", "hush"), "config.yaml", []byte("url: https://hush.corp.example\napi-token: corp-secret-token-123456\n"))

	r := runCLI(t, home, "x", nil, "send", "--url", other.URL)
	if seen.Load() != nil {
		t.Fatalf("config token sent to another host: %v", seen.Load())
	}
	if !strings.Contains(r.stderr, "not sending your API token") {
		t.Fatalf("no note about the withheld token: %q", r.stderr)
	}
	runCLI(t, home, "x", map[string]string{"HUSH_API_TOKEN": "env-secret-token-123456"}, "send", "--url", other.URL)
	if seen.Load() != nil {
		t.Fatalf("env token sent to another host: %v", seen.Load())
	}
	// An env token with no configured server at all goes nowhere either.
	runCLI(t, t.TempDir(), "x", map[string]string{"HUSH_API_TOKEN": "env-secret-token-123456"}, "send", "--url", other.URL)
	if seen.Load() != nil {
		t.Fatalf("unbound env token sent: %v", seen.Load())
	}
	// An explicit --api-token goes where the user says, with warnings.
	r = runCLI(t, home, "x", nil, "send", "--url", other.URL, "--api-token", "flag-token-123456")
	if seen.Load() != "Bearer flag-token-123456" {
		t.Fatalf("--api-token not sent: %v", seen.Load())
	}
	if !strings.Contains(r.stderr, "not the configured server https://hush.corp.example") || !strings.Contains(r.stderr, "visible to other local users") {
		t.Fatalf("missing warnings: %q", r.stderr)
	}
	if strings.Contains(r.stderr, "flag-token-123456") {
		t.Fatal("the token itself was printed")
	}
}

// ---- M4: sender-chosen names never overwrite; safe names ----

func TestForceNeverOverwritesSenderChosenName(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	h := newHarness(t, nil, nil)
	link, _ := craftFile(t, h, craftMeta(".bashrc", "", 15), nil, true)
	dst := t.TempDir()
	writeFile(t, dst, ".bashrc", []byte("# mine\n"))
	writeFile(t, dst, "_bashrc", []byte("# also mine\n"))
	t.Chdir(dst)
	r := h.run("", nil, "open", link, "--force")
	if r.code != 0 || !strings.Contains(r.stderr, "Saved _bashrc (1)") {
		t.Fatalf("%+v", r)
	}
	for name, want := range map[string]string{".bashrc": "# mine\n", "_bashrc": "# also mine\n"} {
		if got := readFile(filepath.Join(dst, name)); string(got) != want {
			t.Fatalf("%s was overwritten: %q", name, got)
		}
	}
}

func TestSafeFileNameHardening(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		// dotfiles and option-like names
		".bashrc": "_bashrc", "..ssh": "__ssh", ".git": "_git", "-rf": "_rf", "-": "_", "--": "__", "-.-": "___", "--x.txt": "__x.txt", "....": "", " .envrc": "_envrc",
		"\u200b.bashrc": "_bashrc",
		// Windows device names, any case, any extension
		"CON": "", "con": "", "nul.txt": "", "COM1": "", "aux": "", "LPT9.log": "", "PRN.tar.gz": "", "com¹": "", "CON .txt": "",
		"CONSOLE": "CONSOLE", "COM10": "COM10", "LPT": "LPT", "nullable.txt": "nullable.txt",
		// invisible format characters are dropped
		"report.pdf\u200b.exe": "report.pdf.exe", "in\u2060voice\ufeff.pdf": "invoice.pdf", "a\u00adb": "ab",
		// slash lookalikes are dropped
		"report∕etc": "reportetc", "a／b": "ab", "a⁄b": "ab", "a⧸b": "ab", "a＼b": "ab",
		// trailing dots and spaces (Windows strips them)
		"name.": "name", "name. . ": "name",
		// still rejected
		"0\u20290": "", "a\u2028b": "", "a\ue000b": "", "evil\u202etxt.exe": "", "a\u2066b": "", "a\x1bb": "", "a\u0085b": "", "\xff": "",
		strings.Repeat("é", 128): "", strings.Repeat("é", 127) + "x": strings.Repeat("é", 127) + "x",
		// unchanged
		"filé.txt": "filé.txt", "~": "~", "a b.pdf": "a b.pdf",
	} {
		if got := safeFileName(in); got != want {
			t.Errorf("safeFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzSafeFileName(f *testing.F) {
	for _, s := range []string{"a.pdf", "../x", `..\x`, "C:x", "a/b", ".", "..", " .. ", ".bashrc", "CON.txt", "a\u200bb", "a∕b", "-rf", "name."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n := safeFileName(s)
		if n == "" {
			return
		}
		if strings.ContainsAny(n, "/\\:\x00") || n == "." || n == ".." || len(n) > 255 || !utf8.ValidString(n) ||
			strings.TrimSpace(n) != n || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "-") || strings.HasSuffix(n, ".") ||
			isWindowsDeviceName(n) || termSafe(n, false) != n {
			t.Fatalf("unsafe name %q from %q", n, s)
		}
		for _, r := range n {
			if isSlashLookalike(r) || r == '\u200b' || r == '\ufeff' || r == '\u202e' {
				t.Fatalf("unsafe rune %U in %q from %q", r, n, s)
			}
		}
		if safeFileName(n) != n {
			t.Fatalf("not idempotent: %q -> %q -> %q", s, n, safeFileName(n))
		}
	})
}

// ---- L2: text from the sender or server cannot drive the terminal ----

func TestTermSafe(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"plain é ✓":        "plain é ✓",
		"a\x1b[2Jb":        `a\x1b[2Jb`,
		"bell\x07 cr\r":    `bell\x07 cr\x0d`,
		"c1\u0085\u009b":   `c1\x85\x9b`,
		"bidi\u202etxt":    `bidi\u202etxt`,
		"iso\u2066x\u2069": `iso\u2066x\u2069`,
		"ls\u2028":         `ls\u2028`,
		"bad\xffutf8":      `bad\xffutf8`,
		"real � stays":     "real � stays",
		"del\x7f":          `del\x7f`,
	} {
		if got := termSafe(in, false); got != want {
			t.Errorf("termSafe(%q) = %q, want %q", in, got, want)
		}
	}
	if got := termSafe("a\nb\tc\x1b", true); got != "a\nb\tc\\x1b" {
		t.Errorf("keepNewlines: %q", got)
	}
	if got := termSafe("a\nb", false); got != `a\x0ab` {
		t.Errorf("newline: %q", got)
	}
}

func hasTerminalControl(s string) bool {
	// U+009B (CSI) must be spelled as a rune: "\x9b" would be a lone invalid
	// byte, which ContainsAny never matches against the encoded rune. Raw
	// invalid UTF-8 is caught separately.
	return strings.ContainsAny(s, "\x1b\x07\r\u009b\u202e\u2066\u0085") || !utf8.ValidString(s)
}

func TestSenderAndServerTextIsEscaped(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	h := newHarness(t, nil, nil)
	link, _ := craftFile(t, h, craftMeta("a\x1b]0;x\x07.txt", "hi\x1b]0;pwned\x07\x1b[2J\x1b[1A\rSaved fake.txt\nline2\u202e", 1), nil, true)
	t.Chdir(t.TempDir())
	r := h.run("", nil, "open", link)
	if r.code != 0 || hasTerminalControl(r.stderr) {
		t.Fatalf("raw control characters on stderr: %+v", r)
	}
	if !strings.Contains(r.stderr, `Note: hi\x1b]0;pwned\x07\x1b[2J\x1b[1A\x0dSaved fake.txt`) || !strings.Contains(r.stderr, "\n      line2\\u202e") {
		t.Fatalf("note not shown escaped and indented: %q", r.stderr)
	}

	// Server error message and code.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fakeWrite(w, []byte(`{"error":"boom\u001b[2J\u001b]0;owned\u0007\u202e","code":"x\u001b[31m\u009b"}`))
	}))
	defer srv.Close()
	r = runCLI(t, t.TempDir(), "x", nil, "send", "--url", srv.URL)
	if r.code != exitServer || hasTerminalControl(r.stderr) || !strings.Contains(r.stderr, `boom\x1b[2J`) {
		t.Fatalf("server error: %+v", r)
	}

	// Redirect Location with bidi/C1 characters and credentials (a raw
	// server: Go's refuses to write such a header; Go's client already
	// rejects ASCII controls in headers, but not these).
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }() // also ends the accept loop
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()            // fake server: best effort
				_, _ = http.ReadRequest(bufio.NewReader(c)) // consume the request; the answer is fixed
				fakeWrite(c, []byte("HTTP/1.1 302 Found\r\nLocation: https://u:pw@evil.example/\u202eexe.pdf\u0085\u009b2J#frag\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			}(c)
		}
	}()
	r = runCLI(t, t.TempDir(), "x", nil, "send", "--url", "http://"+ln.Addr().String())
	if r.code != exitServer || hasTerminalControl(r.stderr) || !strings.Contains(r.stderr, "unexpected redirect") || strings.Contains(r.stderr, "pw@") {
		t.Fatalf("redirect: %+v", r)
	}

	// A links URL with control characters from the server is refused.
	h2 := newHarness(t, nil, jsonPatch("/api/config", func(m map[string]any) { m["linksUrl"] = "https://x.example/\u202egpj" }))
	r = runCLI(t, t.TempDir(), "x", map[string]string{"HUSH_API": h2.ts.URL}, "send")
	if r.code != exitServer || r.stdout != "" || hasTerminalControl(r.stderr) {
		t.Fatalf("linksUrl: %+v", r)
	}
}

// ---- L1: secrets off the command line ----

func TestLinkFromStdinOrEnv(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	link := h.mustSend("via stdin", nil, "--one-time=false")
	if r := h.run(link+"\n", nil, "open", "-"); r.code != 0 || r.stdout != "via stdin" {
		t.Fatalf("open -: %+v", r)
	}
	if r := h.run("", map[string]string{"HUSH_LINK": link}, "open"); r.code != 0 || r.stdout != "via stdin" {
		t.Fatalf("HUSH_LINK: %+v", r)
	}
	expectCode(t, h.run("", nil, "open", "-"), exitUsage, "no link on stdin")
	expectCode(t, h.run("", nil, "open"), exitUsage, "HUSH_LINK")

	// Link on the first line, password on the second.
	pw := h.mustSend("pw secret", map[string]string{"HUSH_PASSWORD": "hunter2"})
	if r := h.run(pw+"\r\nhunter2\n", nil, "open", "-", "--password-stdin"); r.code != 0 || r.stdout != "pw secret" {
		t.Fatalf("link + password on stdin: %+v", r)
	}
}

func TestArgvSecretWarnings(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil, nil)
	r := h.send("x", map[string]string{"HUSH_URL": h.ts.URL}, "--separate-key", "--api-token", "tok-0123456789abcdef")
	if r.code != 0 || !strings.Contains(r.stderr, "--api-token on the command line") {
		t.Fatalf("%+v", r)
	}
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	o := h.run("", nil, "open", lines[0], "--key", lines[1])
	if o.code != 0 || o.stdout != "x" || !strings.Contains(o.stderr, "--key on the command line") || strings.Contains(o.stderr, lines[1]) {
		t.Fatalf("%+v", o)
	}
}

func TestNoteFile(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	h := newHarness(t, nil, nil)
	src := t.TempDir()
	path := writeFile(t, src, "f.bin", []byte("data"))
	note := writeFile(t, src, "note.txt", []byte("from a file\nsecond line\n"))
	link := h.mustSend("", nil, "--file", path, "--note-file", note)
	t.Chdir(t.TempDir())
	if r := h.run("", nil, "open", link); r.code != 0 || !strings.Contains(r.stderr, "Note: from a file\n      second line\n") {
		t.Fatalf("%+v", r)
	}
	expectCode(t, h.send("", nil, "--file", path, "--note-file", note, "--note", "x"), exitUsage, "either --note or --note-file")
	expectCode(t, h.send("x", nil, "--note-file", note), exitUsage, "only applies to --file")
	expectCode(t, h.send("", nil, "--file", path, "--note-file", filepath.Join(src, "missing")), exitUsage, "no such file")
	bad := writeFile(t, src, "bad.txt", []byte("\xff\xfe"))
	expectCode(t, h.send("", nil, "--file", path, "--note-file", bad), exitUsage, "not UTF-8")
}

func TestHelpDocumentsSecretInputs(t *testing.T) {
	t.Parallel()

	r := runCLI(t, t.TempDir(), "", nil, "help")
	for _, want := range []string{"open -", "HUSH_LINK", "--note-file", "visible to other local\nusers (ps)", "only sent to the configured server", "never replaces an existing file"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("help lacks %q", want)
		}
	}
}

// ---- L3: a decrypted one-time secret is never silently lost ----

func TestLongNameCollisionStillSaves(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	h := newHarness(t, nil, nil)
	name := strings.Repeat("n", 251) + ".bin" // 255 bytes: "name (1).bin" would be too long
	link, _ := craftFile(t, h, craftMeta(name, "", 5), nil, true)
	dst := t.TempDir()
	writeFile(t, dst, name, []byte("existing"))
	t.Chdir(dst)
	r := h.run("", nil, "open", link)
	if r.code != 0 {
		t.Fatalf("%+v", r)
	}
	alt := strings.Repeat("n", 247) + " (1).bin"
	if got, err := os.ReadFile(filepath.Clean(filepath.Join(dst, alt))); err != nil || len(got) != 5 {
		t.Fatalf("not saved as %q: %v; dir %v", alt, err, listDir(t, dst))
	}
}

func TestCandidateName(t *testing.T) {
	t.Parallel()

	if got := candidateName("dir/a.txt", 0); got != "dir/a.txt" {
		t.Fatal(got)
	}
	if got := candidateName("dir/a.tar.gz", 3); got != "dir/a.tar (3).gz" {
		t.Fatal(got)
	}
	long := strings.Repeat("é", 125) + "x.pdf" // 255 bytes
	got := candidateName(long, 999)
	if len(got) > 255 || !utf8.ValidString(got) || !strings.HasSuffix(got, " (999).pdf") {
		t.Fatalf("%q (%d bytes)", got, len(got))
	}
	noExt := candidateName(strings.Repeat("a", 100)+"."+strings.Repeat("b", 154), 1)
	if len(noExt) > 255 || !strings.HasSuffix(noExt, " (1)") {
		t.Fatalf("%q", noExt)
	}
}

func withSaveHooks(t *testing.T, link func(string, string) error, excl func(string) (*os.File, error)) {
	fs := filesFor(t)
	if link != nil {
		fs.link = link
	}
	if excl != nil {
		fs.createExcl = excl
	}
}

func TestSaveWithoutHardLinksCopies(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	h := newHarness(t, nil, nil)
	link, keys := craftFile(t, h, craftMeta("a.txt", "", 0), nil, true)
	_ = keys
	dst := t.TempDir()
	t.Chdir(dst)
	withSaveHooks(t, func(o, n string) error { return &os.LinkError{Op: "link", Old: o, New: n, Err: syscall.EPERM} }, nil)
	writeFile(t, dst, "a.txt", []byte("existing"))
	r := h.run("", nil, "open", link)
	if r.code != 0 || !strings.Contains(r.stderr, "Saved a (1).txt") {
		t.Fatalf("%+v", r)
	}
	if got := readFile(filepath.Join(dst, "a.txt")); string(got) != "existing" {
		t.Fatal("existing file replaced")
	}
	if st, err := os.Stat(filepath.Join(dst, "a (1).txt")); err != nil || st.Size() != 0 || st.Mode().Perm() != 0o600 {
		t.Fatalf("copy: %v %v", st, err)
	}
}

func TestSaveFailureKeepsDecryptedData(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	h := newHarness(t, nil, nil)
	m := craftMeta("doc.txt", "", 0)
	link, keys := craftFile(t, h, m, nil, true)
	_ = keys
	dst := t.TempDir()
	t.Chdir(dst)
	withSaveHooks(t,
		func(o, n string) error { return &os.LinkError{Op: "link", Old: o, New: n, Err: syscall.EPERM} },
		func(n string) (*os.File, error) { return nil, &os.PathError{Op: "open", Path: n, Err: syscall.EACCES} })
	r := h.run("", nil, "open", link)
	id := strings.TrimPrefix(strings.Split(link, "#")[0], h.ts.URL+"/s/")
	kept := "hush-" + id + ".part"
	if r.code != exitUsage || !strings.Contains(r.stderr, "kept in "+kept) || !strings.Contains(r.stderr, "permission denied") {
		t.Fatalf("%+v; dir %v", r, listDir(t, dst))
	}
	if _, err := os.Stat(filepath.Join(dst, kept)); err != nil {
		t.Fatalf("decrypted data not kept: %v; dir %v", err, listDir(t, dst))
	}
	// The secret really is gone: the kept file is the only copy.
	expectCode(t, h.run("", nil, "open", link), exitServer, "not found")
}

func TestSaveFailureKeepsDataWithContent(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	withSaveHooks(t,
		func(o, n string) error { return &os.LinkError{Op: "link", Old: o, New: n, Err: syscall.ENAMETOOLONG} },
		func(n string) (*os.File, error) {
			return nil, &os.PathError{Op: "open", Path: n, Err: syscall.ENAMETOOLONG}
		})
	sv := saver{mode: saveUnique, id: "AbCdEfGh12345678", fs: filesFor(t)}
	_, err := sv.save(filepath.Join(dir, "x.bin"), func(w io.Writer) (int64, error) {
		n, err := io.WriteString(w, "the only copy")
		return int64(n), err
	})
	if err == nil {
		t.Fatal("no error")
	}
	if got := readFile(filepath.Join(dir, "hush-AbCdEfGh12345678.part")); string(got) != "the only copy" {
		t.Fatalf("kept %q; dir %v; err %v", got, listDir(t, dir), err)
	}
	// A failed or unauthentic fill is discarded, not kept.
	_, err = sv.save(filepath.Join(dir, "y.bin"), func(w io.Writer) (int64, error) {
		if _, werr := io.WriteString(w, "partial"); werr != nil {
			return 0, werr
		}
		return 7, cryptoErr("tampered")
	})
	if err == nil || len(listDir(t, dir)) != 1 {
		t.Fatalf("partial data kept: %v %v", err, listDir(t, dir))
	}
}

// ---- L9: -o without --force is exclusive when the file is written ----

func TestOutputIsExclusiveAtWriteTime(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	dest := filepath.Join(dir, "out.bin")
	sv := saver{mode: saveExclusive, id: "AbCdEfGh12345678"}
	_, err := sv.save(dest, func(w io.Writer) (int64, error) {
		// Someone creates (or symlinks) dest while we download.
		if err := os.WriteFile(dest, []byte("theirs"), 0o600); err != nil {
			return 0, err
		}
		n, err := io.WriteString(w, "secret data")
		return int64(n), err
	})
	if err == nil || !strings.Contains(err.Error(), "created by someone else") {
		t.Fatalf("got %v", err)
	}
	if got := readFile(dest); string(got) != "theirs" {
		t.Fatalf("overwritten: %q", got)
	}
	if got := readFile(filepath.Join(dir, "hush-AbCdEfGh12345678.part")); string(got) != "secret data" {
		t.Fatalf("data not kept: %q", got)
	}
	// --force replaces.
	sv.mode = saveOverwrite
	if _, err := sv.save(dest, func(w io.Writer) (int64, error) { n, err := io.WriteString(w, "new"); return int64(n), err }); err != nil {
		t.Fatal(err)
	}
	if got := readFile(dest); string(got) != "new" {
		t.Fatalf("%q", got)
	}
}

// ---- L6: the download size is bounded by the authenticated metadata ----

// stripLength makes download answers chunked (no Content-Length).
func stripLength(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/file") {
			next.ServeHTTP(&noLength{ResponseWriter: w}, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type noLength struct{ http.ResponseWriter }

func (n *noLength) WriteHeader(code int) {
	n.Header().Del("Content-Length")
	n.ResponseWriter.WriteHeader(code)
}
func (n *noLength) Write(b []byte) (int, error) {
	n.Header().Del("Content-Length")
	return n.ResponseWriter.Write(b)
}

func TestOversizeDownloadFailsFast(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	for _, chunked := range []bool{false, true} {
		var wrap func(http.Handler) http.Handler
		if chunked {
			wrap = stripLength
		}
		h := newHarness(t, nil, wrap)
		// The metadata says 1 byte; the stored stream is a valid 3 MiB one.
		m := craftMeta("small.bin", "", 1)
		key := hushcrypto.NewLinkKey()
		p, _ := m.Marshal()
		env, keys, _ := hushcrypto.SealEnvelope(p, key, "")
		stream := encryptWith(t, keys, m, make([]byte, 3<<20))
		c, _ := newClient(h.ts.URL, "")
		var res createSecretResp
		if err := c.call(context.Background(), request{method: "POST", path: "/api/secrets", json: createSecretReq{Ciphertext: hushcrypto.B64.EncodeToString(env), ExpiresIn: 3600, OneTime: true, HasFile: true, FileSize: int64(len(stream))}}, &res); err != nil {
			t.Fatal(err)
		}
		if err := c.call(context.Background(), request{method: "PUT", path: "/api/secrets/" + res.ID + "/file", body: bytes.NewReader(stream), length: int64(len(stream)), headers: map[string]string{"X-Upload-Token": *res.UploadToken}}, nil); err != nil {
			t.Fatal(err)
		}
		link := h.ts.URL + "/s/" + res.ID + "#" + hushcrypto.B64.EncodeToString(key)
		dst := t.TempDir()
		t.Chdir(dst)
		r := h.run("", nil, "open", link)
		want := "this file is 17 bytes encrypted"
		if chunked {
			want = "more data than this file can have"
		}
		expectCode(t, r, exitCrypto, want)
		if names := listDir(t, dst); len(names) != 0 {
			t.Fatalf("chunked=%v: files left behind: %v", chunked, names)
		}
	}
}

func TestCapReader(t *testing.T) {
	t.Parallel()

	c := &capReader{r: strings.NewReader("0123456789"), left: 4}
	b, err := io.ReadAll(c)
	if !errors.Is(err, errOversize) || string(b) != "0123" {
		t.Fatalf("%q %v", b, err)
	}
	c = &capReader{r: strings.NewReader("0123"), left: 4}
	if b, err := io.ReadAll(c); err != nil || string(b) != "0123" {
		t.Fatalf("exact size: %q %v", b, err)
	}
}

// ---- L7: idle and overall timeouts ----

func shortTimeouts(t *testing.T, idle, call time.Duration) {
	seamsFor(t).timeouts = &timeouts{call: call, idle: idle}
}

func TestStalledServersTimeOut(t *testing.T) {
	t.Parallel()

	shortTimeouts(t, 300*time.Millisecond, 2*time.Second)
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fakeWrite(w, []byte(`{"limits":`))
		fakeFlush(w)
		<-r.Context().Done()
	}))
	defer stall.Close()
	start := time.Now()
	r := runCLI(t, t.TempDir(), "x", nil, "send", "--url", stall.URL)
	if r.code != exitServer || !strings.Contains(r.stderr, "stopped sending") || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("idle JSON body: %+v after %v", r, time.Since(start))
	}

	shortTimeouts(t, 300*time.Millisecond, 700*time.Millisecond)
	trickle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fakeWrite(w, []byte(`{"x":"`))
		for {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
				fakeWrite(w, []byte("a"))
				fakeFlush(w)
			}
		}
	}))
	defer trickle.Close()
	start = time.Now()
	r = runCLI(t, t.TempDir(), "x", nil, "send", "--url", trickle.URL)
	if r.code != exitServer || !strings.Contains(r.stderr, "did not answer within") || time.Since(start) > 3*time.Second {
		t.Fatalf("trickling JSON: %+v after %v", r, time.Since(start))
	}
}

func TestStalledDownloadTimesOut(t *testing.T) {
	// Not parallel: t.Chdir: the CLI saves files into the process working directory.
	shortTimeouts(t, 300*time.Millisecond, 5*time.Second)
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/file") {
				w.WriteHeader(200)
				fakeWrite(w, []byte("partial"))
				fakeFlush(w)
				<-r.Context().Done()
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	link, _ := craftFile(t, h, craftMeta("a.bin", "", 10), nil, false)
	dst := t.TempDir()
	t.Chdir(dst)
	start := time.Now()
	r := h.run("", nil, "open", link)
	if r.code != exitServer || !strings.Contains(r.stderr, "stopped sending") || time.Since(start) > 3*time.Second {
		t.Fatalf("%+v after %v", r, time.Since(start))
	}
	if names := listDir(t, dst); len(names) != 0 {
		t.Fatalf("left behind: %v", names)
	}
}

// ---- L8: errors never echo keys or credentials; Info: no userinfo links ----

func TestErrorsNeverEchoKeyOrCredentials(t *testing.T) {
	t.Parallel()

	const key = "SECRETKEYxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
	for _, args := range [][]string{
		{"open", "https://hush.example/x/abcdefgh#" + key},
		{"open", "ftp://hush.example/s/abcdefgh#" + key},
		{"open", "https://user:hunter2@hush.example/s/abcdefgh#" + key},
		{"open", "https://hush.example/s/abcdefgh#" + key, "--api", "https://u:hunter2@api.example"},
		{"send", "--url", "https://user:hunter2@hush.example"},
		{"send", "--url", "https://hush.example/#" + key, "--api", "http://127.0.0.1:1"},
		{"send", "--api", "https://u:hunter2@api.example"},
	} {
		r := runCLI(t, t.TempDir(), "x", nil, args...)
		if r.code == 0 || strings.Contains(r.stderr, key) || strings.Contains(r.stderr, "hunter2") {
			t.Errorf("%v: exit %d, stderr %q", args, r.code, r.stderr)
		}
	}
	for in, want := range map[string]string{
		"https://hush.example/s/abc#KEY":       "https://hush.example/s/abc#<key removed>",
		"https://u:p@h.example/x?q=1#K":        "https://<credentials removed>@h.example/x?q=1#<key removed>",
		"https://a@b@h.example/":               "https://<credentials removed>@h.example/",
		"u:p@host/s/x":                         "<credentials removed>@host/s/x",
		"https://h.example/a@b":                "https://h.example/a@b",
		"https://h.example\x1b[2J/s/abc#K\x1b": `https://h.example\x1b[2J/s/abc#<key removed>`,
	} {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// Found by FuzzParseLink: the base was built from the decoded path.
func TestLinkBaseKeepsPathEscaped(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"https://h.example/%3F/s/abcdefgh#k":     "https://h.example/%3F",
		"http://0/%09/s/abcdefgh#k":              "http://0/%09",
		"https://h.example/a%2Fb/s/abcdefgh#k":   "https://h.example/a%2Fb",
		"https://h.example/pre%20fix/s/abcdefgh": "https://h.example/pre%20fix",
	} {
		p, err := parseLink(in)
		if err != nil || p.base != want {
			t.Errorf("%q: base %q, %v", in, p.base, err)
			continue
		}
		c, err := newClient(p.base, "")
		if err != nil || c.base != want {
			t.Errorf("%q: client base %q, %v", in, c.base, err)
		}
	}
}

func TestLinksWithCredentialsAreRejected(t *testing.T) {
	t.Parallel()

	for _, l := range []string{
		"https://good.example@evil.example/s/abcdefgh#k",
		"https://good.example:443@evil.example/s/abcdefgh#k",
		"https://:@evil.example/s/abcdefgh#k",
	} {
		if p, err := parseLink(l); err == nil {
			t.Errorf("%q accepted as %+v", l, p)
		} else if strings.Contains(err.Error(), "#k") {
			t.Errorf("%q: key echoed: %v", l, err)
		}
	}
}

func FuzzParseLink(f *testing.F) {
	for _, s := range []string{"https://h.example/s/abcdefgh#AAAA", "https://u@h/s/abcdefgh#k", "http://h:1/p/s/abcdefgh/", "https://h/%2e/s/abcdefgh#k"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := parseLink(s)
		if err != nil {
			if i := strings.IndexByte(s, '#'); i >= 0 && len(s)-i > 8 && strings.Contains(err.Error(), s[i:]) {
				t.Fatalf("error echoes the fragment: %v", err)
			}
			return
		}
		if !secretIDRe.MatchString(p.id) || !(strings.HasPrefix(p.base, "http://") || strings.HasPrefix(p.base, "https://")) {
			t.Fatalf("bad parse %+v from %q", p, s)
		}
		if c, err := newClient(p.base, ""); err == nil && !sameOrigin(c.base, p.base) {
			t.Fatalf("client origin %q differs from link origin %q", c.base, p.base)
		}
	})
}
