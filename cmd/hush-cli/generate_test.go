package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/HBTGmbH/hush/internal/passgen"
)

var generatedLine = regexp.MustCompile(`(?m)^Generated (password|passphrase) \(about (\d+) bits; shown only now, keep it private\): (.+)$`)

// sendGenerated runs send --generate and returns the link and the value
// shown on stderr (exactly once).
func sendGenerated(t *testing.T, h *harness, envs map[string]string, args ...string) (link, value, kind string, bits int) {
	t.Helper()
	r := h.send("", envs, append([]string{"--generate"}, args...)...)
	if r.code != 0 {
		t.Fatalf("send --generate %v: %d %s", args, r.code, r.stderr)
	}
	m := generatedLine.FindAllStringSubmatch(r.stderr, -1)
	if len(m) != 1 {
		t.Fatalf("want the generated value once on stderr, got %q", r.stderr)
	}
	if strings.Contains(r.stdout, m[0][3]) {
		t.Fatal("the generated value is on stdout")
	}
	bits, _ = strconv.Atoi(m[0][2])
	return strings.TrimSpace(r.stdout), m[0][3], m[0][1], bits
}

// send --generate → open: the recipient gets exactly what the sender was shown.
func TestGenerateRoundTrip(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil)

	link, pw, kind, bits := sendGenerated(t, h, nil)
	alphabet, _ := passgen.Defaults().Alphabet()
	if kind != "password" || bits != 129 || len(pw) != 20 || strings.Trim(pw, alphabet) != "" {
		t.Fatalf("default: %s %q (%d bits)", kind, pw, bits)
	}
	if r := h.run("", nil, "open", link); r.code != 0 || r.stdout != pw {
		t.Fatalf("open: %+v, want %q", r, pw)
	}

	link, pw, _, bits = sendGenerated(t, h, nil, "--length", "8", "--symbols=false", "--avoid-lookalikes")
	if len(pw) != 8 || strings.ContainsAny(pw, passgen.Symbols+passgen.Lookalikes) || bits != 45 {
		t.Fatalf("8 characters: %q (%d bits)", pw, bits)
	}
	if r := h.run("", nil, "open", link); r.code != 0 || r.stdout != pw {
		t.Fatalf("open: %+v, want %q", r, pw)
	}

	// A passphrase, with a link password from HUSH_PASSWORD.
	link, pw, kind, bits = sendGenerated(t, h, map[string]string{"HUSH_PASSWORD": "link-pw"},
		"--passphrase", "--words", "4", "--separator", "space", "--capitalize", "--add-digit")
	words := strings.Split(pw, " ")
	if kind != "passphrase" || len(words) != 4 || bits != 57 {
		t.Fatalf("passphrase: %s %q (%d bits)", kind, pw, bits)
	}
	for _, w := range words {
		w = strings.ToLower(strings.TrimRight(w, "0123456789"))
		if !slices.Contains(passgen.Words(), w) {
			t.Fatalf("%q is not an EFF word", w)
		}
	}
	if r := h.run("", nil, "open", link); r.code == 0 {
		t.Fatal("opened without the link password")
	}
	if r := h.run("", map[string]string{"HUSH_PASSWORD": "link-pw"}, "open", link); r.code != 0 || r.stdout != pw {
		t.Fatalf("open: %+v, want %q", r, pw)
	}

	for sep, want := range map[string]string{"none": "", "": "", ".": ".", "_": "_", "-": "-", " ": " "} {
		_, pw, _, _ := sendGenerated(t, h, nil, "--passphrase", "--words", "3", "--separator", sep)
		if want != "" && strings.Count(pw, want) < 2 || want == "" && strings.ContainsAny(pw, " ._") {
			t.Errorf("separator %q: %q", sep, pw)
		}
	}
}

func TestGenerateFlagValidation(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil)
	dir := t.TempDir()
	file := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--length", "30"}, "--length only applies to --generate"},
		{[]string{"--passphrase"}, "--passphrase only applies to --generate"},
		{[]string{"--symbols=false"}, "--symbols only applies to --generate"},
		{[]string{"--generate", "--file", file}, "cannot be combined with --file"},
		{[]string{"--generate", "--password-stdin"}, "--password-stdin can't be used"},
		{[]string{"--generate", "--note", "n"}, "--note only applies to --file"},
		{[]string{"--generate", "--words", "5"}, "--words only applies to --passphrase"},
		{[]string{"--generate", "--add-digit"}, "--add-digit only applies to --passphrase"},
		{[]string{"--generate", "--passphrase", "--length", "12"}, "--length applies to character passwords"},
		{[]string{"--generate", "--passphrase", "--avoid-lookalikes"}, "--avoid-lookalikes applies to character passwords"},
		{[]string{"--generate", "--upper=false", "--lower=false", "--digits=false", "--symbols=false"}, "--upper, --lower, --digits and --symbols: choose at least one"},
		{[]string{"--generate", "--length", "7"}, "--length: the length must be from 8 to 128"},
		{[]string{"--generate", "--length", "129"}, "--length: the length must be from 8 to 128"},
		{[]string{"--generate", "--length", "3"}, "--length: 3 characters cannot contain all 4"},
		{[]string{"--generate", "--passphrase", "--words", "2"}, "--words: the number of words must be from 3 to 20"},
		{[]string{"--generate", "--passphrase", "--words", "21"}, "--words: the number of words must be from 3 to 20"},
		{[]string{"--generate", "--passphrase", "--separator", ","}, "--separator must be one of"},
		{[]string{"--generate", "--length", "x"}, "invalid value"},
	} {
		expectCode(t, h.send("", nil, c.args...), exitUsage, c.want)
	}
	if n := h.count(http.MethodPost, "/api/secrets"); n != 0 {
		t.Errorf("%d secrets created by refused commands", n)
	}
}

// --generate never reads stdin, not even to check it: the input stays for
// whoever shares it. Before, a probe consumed a byte (or blocked) and refused.
func TestGenerateIgnoresStdin(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil)
	in := &countingReader{r: strings.NewReader("my own secret")}
	r := runSendWith(t, h, in, "--generate")
	if r.code != 0 || !generatedLine.MatchString(r.stderr) {
		t.Fatalf("send --generate with stdin: %+v", r)
	}
	if in.reads != 0 {
		t.Fatalf("stdin was read %d times", in.reads)
	}
	if got := h.run("", nil, "open", strings.TrimSpace(r.stdout)); got.stdout == "my own secret" || got.stdout != generatedLine.FindStringSubmatch(r.stderr)[3] {
		t.Fatalf("sent %q, shown %q", got.stdout, r.stderr)
	}
}

// while read -r u; do hush-cli send --generate; done < users: every line
// reaches `read`, and every run sends a generated value. stdin is a shared
// regular file (and then a pipe), as the shell passes it.
func TestGenerateWhileReadLoop(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, nil)
	lines := []string{"alice", "bob", "carol"}
	p := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p) //nolint:gosec // G304: the test's own temp file
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pr.Close(); _ = pw.Close() })
	if _, err := pw.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()

	for _, stdin := range []*os.File{f, pr} {
		var got []string
		for {
			line, ok := shellReadLine(t, stdin) // the shell's `read`: byte by byte up to the newline
			if !ok {
				break
			}
			got = append(got, line)
			if r := runSendWith(t, h, stdin, "--generate"); r.code != 0 || !generatedLine.MatchString(r.stderr) {
				t.Fatalf("%s: send --generate after %q: %+v", stdin.Name(), line, r)
			}
		}
		if !slices.Equal(got, lines) {
			t.Errorf("%s: the loop read %q, want %q", stdin.Name(), got, lines)
		}
	}
}

// countingReader counts Read calls.
type countingReader struct {
	r     io.Reader
	reads int
}

func (c *countingReader) Read(b []byte) (int, error) {
	c.reads++
	return c.r.Read(b)
}

// runSendWith runs send with stdin as given (not a string).
func runSendWith(t *testing.T, h *harness, stdin io.Reader, args ...string) result {
	t.Helper()
	var out, errb strings.Builder
	e := env{stdin: stdin, stdout: &out, stderr: &errb,
		getenv:  func(string) string { return "" },
		homeDir: func() (string, error) { return h.home, nil },
		isTTY:   func(io.Reader) bool { return false },
	}
	code := run(t.Context(), append([]string{"send", "--url", h.ts.URL}, args...), e)
	return result{code, out.String(), errb.String()}
}

// shellReadLine reads one line a byte at a time, like sh's read builtin on a pipe.
func shellReadLine(t *testing.T, r io.Reader) (string, bool) {
	t.Helper()
	var line []byte
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n == 1 && b[0] == '\n' {
			return string(line), true
		}
		if n == 1 {
			line = append(line, b[0])
		}
		if err != nil {
			return string(line), len(line) > 0
		}
	}
}

// The generated value is shown only after the secret exists: a failed send
// shows nothing.
func TestGenerateShowsNothingOnFailure(t *testing.T) {
	t.Parallel()
	h := newHarness(t, nil, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/api/secrets" {
				http.Error(w, `{"error":"storage full","code":"storage_full"}`, http.StatusInsufficientStorage)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	r := h.send("", nil, "--generate")
	if r.code == 0 || strings.Contains(r.stderr, "Generated") {
		t.Fatalf("%+v", r)
	}
}
