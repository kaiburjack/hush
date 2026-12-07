package passgen

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"unicode"
)

// fixturePath is shared with web/src/lib/passgen.test.ts.
const fixturePath = "../../testdata/passgen-vectors.json"

type fixture struct {
	Wordlist struct {
		Path        string `json:"path"`
		FileSHA256  string `json:"fileSha256"`
		WordsSHA256 string `json:"wordsSha256"`
		Count       int    `json:"count"`
		First       string `json:"first"`
		Last        string `json:"last"`
	} `json:"wordlist"`
	Classes struct {
		Upper      string `json:"upper"`
		Lower      string `json:"lower"`
		Digits     string `json:"digits"`
		Symbols    string `json:"symbols"`
		Lookalikes string `json:"lookalikes"`
	} `json:"classes"`
	Defaults Options `json:"defaults"`
	Limits   struct {
		MinLength  int      `json:"minLength"`
		MaxLength  int      `json:"maxLength"`
		MinWords   int      `json:"minWords"`
		MaxWords   int      `json:"maxWords"`
		Separators []string `json:"separators"`
	} `json:"limits"`
	Options []struct {
		Name        string  `json:"name"`
		Options     Options `json:"options"`
		Alphabet    string  `json:"alphabet"`
		EntropyBits float64 `json:"entropyBits"`
		DisplayBits int     `json:"displayBits"`
	} `json:"options"`
	Invalid []struct {
		Name    string  `json:"name"`
		Options Options `json:"options"`
		Error   string  `json:"error"`
	} `json:"invalid"`
	Sequences []struct {
		Name     string   `json:"name"`
		Options  Options  `json:"options"`
		Random   []uint32 `json:"random"`
		Password string   `json:"password"`
	} `json:"sequences"`
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	b, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// TestFixture: the web app checks the same file (web/src/lib/passgen.test.ts),
// so both define the same alphabets, entropy, errors and draws.
func TestFixture(t *testing.T) {
	t.Parallel()
	f := loadFixture(t)
	if f.Classes.Upper != Upper || f.Classes.Lower != Lower || f.Classes.Digits != Digits ||
		f.Classes.Symbols != Symbols || f.Classes.Lookalikes != Lookalikes {
		t.Errorf("classes differ from the fixture: %+v", f.Classes)
	}
	if f.Defaults != Defaults() {
		t.Errorf("defaults %+v, fixture %+v", Defaults(), f.Defaults)
	}
	l := f.Limits
	if l.MinLength != MinLength || l.MaxLength != MaxLength || l.MinWords != MinWords || l.MaxWords != MaxWords ||
		strings.Join(l.Separators, "|") != strings.Join(Separators, "|") {
		t.Errorf("limits differ: %+v", l)
	}
	if f.Wordlist.Path != "internal/passgen/eff_large_wordlist.txt" || f.Wordlist.FileSHA256 != WordlistSHA256 || f.Wordlist.Count != WordCount {
		t.Errorf("wordlist %+v", f.Wordlist)
	}

	for _, c := range f.Options {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			a, err := c.Options.Alphabet()
			if err != nil || a != c.Alphabet {
				t.Errorf("alphabet %q (%v), want %q", a, err, c.Alphabet)
			}
			bits, err := c.Options.Entropy()
			if err != nil || math.Abs(bits-c.EntropyBits) > 1e-9 {
				t.Errorf("entropy %v (%v), want %v", bits, err, c.EntropyBits)
			}
			if DisplayBits(bits) != c.DisplayBits {
				t.Errorf("display %d, want %d", DisplayBits(bits), c.DisplayBits)
			}
		})
	}
	for _, c := range f.Invalid {
		t.Run("invalid: "+c.Name, func(t *testing.T) {
			t.Parallel()
			var e *Error
			if err := c.Options.Validate(); !errors.As(err, &e) || e.Code != c.Error {
				t.Errorf("Validate: %v, want code %s", err, c.Error)
			}
			if _, err := c.Options.Entropy(); err == nil {
				t.Error("Entropy accepted it")
			}
			if _, err := c.Options.Alphabet(); err == nil {
				t.Error("Alphabet accepted it")
			}
			if _, err := Generate(c.Options, rand.Reader); err == nil {
				t.Error("Generate accepted it")
			}
			if _, _, err := New(c.Options); err == nil {
				t.Error("New accepted it")
			}
		})
	}
	for _, c := range f.Sequences {
		t.Run("sequence: "+c.Name, func(t *testing.T) {
			t.Parallel()
			var raw []byte
			for _, v := range c.Random {
				raw = binary.BigEndian.AppendUint32(raw, v)
			}
			r := bytes.NewReader(raw)
			got, err := Generate(c.Options, r)
			if err != nil || got != c.Password {
				t.Fatalf("Generate = %q (%v), want %q", got, err, c.Password)
			}
			if r.Len() != 0 {
				t.Errorf("%d random bytes left over: the draws differ from the web app's", r.Len())
			}
		})
	}
}

// TestWordlist pins the embedded EFF list: the web build checks the same
// SHA-256 (web/src/lib/wordlist.ts), so the CLI and the web app can never
// draw from different lists.
func TestWordlist(t *testing.T) {
	t.Parallel()
	f := loadFixture(t)
	sum := sha256.Sum256(wordlistFile)
	if hex.EncodeToString(sum[:]) != WordlistSHA256 {
		t.Fatalf("embedded wordlist SHA-256 %x", sum)
	}
	w := Words()
	if len(w) != WordCount || w[0] != f.Wordlist.First || w[len(w)-1] != f.Wordlist.Last {
		t.Fatalf("%d words, %q … %q", len(w), w[0], w[len(w)-1])
	}
	ws := sha256.Sum256([]byte(strings.Join(w, "\n")))
	if hex.EncodeToString(ws[:]) != f.Wordlist.WordsSHA256 {
		t.Errorf("words SHA-256 %x, fixture %s", ws, f.Wordlist.WordsSHA256)
	}
	if diceIndex(0) != "11111" || diceIndex(WordCount-1) != "66666" || diceIndex(1) != "11112" || diceIndex(6) != "11121" {
		t.Error("dice indices")
	}
}

func TestWordlistRejectsChanges(t *testing.T) {
	t.Parallel()
	if _, err := parseWordlist(append(bytes.Clone(wordlistFile), "66667\textra\n"...)); err == nil {
		t.Error("a list with another SHA-256 was accepted")
	}
	lines := strings.SplitAfter(string(wordlistFile), "\n")
	lines = lines[:len(lines)-1] // the empty string after the last newline
	edit := func(i int, line string) []byte {
		c := append([]string(nil), lines...)
		c[i] = line
		return []byte(strings.Join(c, ""))
	}
	for name, b := range map[string][]byte{
		"no final newline":    bytes.TrimSuffix(wordlistFile, []byte("\n")),
		"empty":               nil,
		"a line short":        []byte(strings.Join(lines[1:], "")),
		"index out of order":  edit(1, "11113\tabdomen\n"),
		"duplicate word":      edit(1, "11112\tabacus\n"),
		"upper case":          edit(1, "11112\tAbdomen\n"),
		"no tab":              edit(1, "11112 abdomen\n"),
		"empty word":          edit(1, "11112\t\n"),
		"carriage return":     edit(1, "11112\tabdomen\r\n"),
		"digit in a word":     edit(1, "11112\tabd0men\n"),
		"space inside a word": edit(1, "11112\tabd omen\n"),
	} {
		if _, err := parseLines(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if w, err := parseLines(wordlistFile); err != nil || len(w) != WordCount {
		t.Fatalf("the real list: %d words, %v", len(w), err)
	}
}

// counterStream is a fixed pseudo-random sequence of 32-bit values (SHA-256
// in counter mode), keyed by name, mapped into [lo, 1<<32).
type counterStream struct {
	name string
	lo   uint64
	n    int
}

func (c *counterStream) Read(p []byte) (int, error) {
	for i := 0; i+4 <= len(p); i += 4 {
		h := sha256.Sum256(fmt.Appendf(nil, "%s/%d", c.name, c.n))
		c.n++
		v := c.lo + binary.BigEndian.Uint64(h[:8])%(1<<32-c.lo)
		binary.BigEndian.PutUint32(p[i:], uint32(v)) //nolint:gosec // G115: v < 1<<32 by construction
	}
	return len(p) - len(p)%4, nil
}

// TestUniformHasNoModuloBias draws from a source concentrated just below
// 2^32, where a plain modulo would be visibly biased: the 76 values at and
// above the largest multiple of 90 would land on residues 0-75 and double
// their frequency. With rejection, every residue is equally likely. The
// sample is fixed, so the result is deterministic.
func TestUniformHasNoModuloBias(t *testing.T) {
	t.Parallel()
	const n = 90
	const span = 1 << 32
	limit := uint64(span - span%n) // 4294967220
	if limit != 4294967220 {
		t.Fatalf("limit %d", limit)
	}
	src := &source{r: &counterStream{name: "bias", lo: limit - n}} // 90 accepted values, 76 to reject
	counts := make([]int, n)
	const draws = 90_000
	for range draws {
		k, err := src.uniform(n)
		if err != nil {
			t.Fatal(err)
		}
		counts[k]++
	}
	chi2 := 0.0
	const expected = float64(draws) / n
	for _, c := range counts {
		chi2 += (float64(c) - expected) * (float64(c) - expected) / expected
	}
	t.Logf("chi-square %.1f (89 degrees of freedom)", chi2)
	// 89 degrees of freedom: the 99.999% quantile is about 155. A modulo
	// without rejection gives about 50,000 here.
	if chi2 > 155 {
		t.Errorf("chi-square %.1f over %d residues: biased (%v)", chi2, n, counts)
	}

	// The boundary itself: limit is rejected, limit-1 accepted.
	var raw []byte
	raw = binary.BigEndian.AppendUint32(raw, uint32(limit))
	raw = binary.BigEndian.AppendUint32(raw, math.MaxUint32)
	raw = binary.BigEndian.AppendUint32(raw, uint32(limit-1))
	r := bytes.NewReader(raw)
	if k, err := (&source{r: r}).uniform(n); err != nil || k != n-1 || r.Len() != 0 {
		t.Errorf("uniform = %d, %v, %d bytes left", k, err, r.Len())
	}
	if _, err := (&source{r: r}).uniform(0); err == nil {
		t.Error("uniform(0) accepted")
	}
}

func TestEveryClassAppears(t *testing.T) {
	t.Parallel()
	for _, o := range []Options{
		{Kind: KindChars, Length: 8, Upper: true, Lower: true, Digits: true, Symbols: true, AvoidLookalikes: true},
		{Kind: KindChars, Length: 8, Upper: true, Digits: true},
		{Kind: KindChars, Length: 20, Upper: true, Lower: true, Digits: true, Symbols: true},
		{Kind: KindChars, Length: 128, Lower: true, Symbols: true, AvoidLookalikes: true},
	} {
		alphabet, err := o.Alphabet()
		if err != nil {
			t.Fatal(err)
		}
		for range 500 {
			s, bits, err := New(o)
			if err != nil || len(s) != o.Length || bits <= 0 {
				t.Fatalf("%+v: %q %v %v", o, s, bits, err)
			}
			if strings.Trim(s, alphabet) != "" {
				t.Fatalf("%q has characters outside %q", s, alphabet)
			}
			for _, c := range o.classes() {
				if !strings.ContainsAny(s, c.chars) {
					t.Fatalf("%q lacks one of %q", s, c.chars)
				}
			}
			if o.AvoidLookalikes && strings.ContainsAny(s, Lookalikes) {
				t.Fatalf("%q has a look-alike", s)
			}
		}
	}
}

func TestPassphraseWords(t *testing.T) {
	t.Parallel()
	known := map[string]bool{}
	for _, w := range Words() {
		known[w] = true
	}
	for _, o := range []Options{
		{Kind: KindPassphrase, Words: 6, Separator: " "},
		{Kind: KindPassphrase, Words: 3, Separator: ".", Capitalize: true},
		{Kind: KindPassphrase, Words: 20, Separator: "_", AddDigit: true},
		{Kind: KindPassphrase, Words: 4, Separator: " ", Capitalize: true, AddDigit: true},
	} {
		for range 200 {
			s, _, err := New(o)
			if err != nil {
				t.Fatal(err)
			}
			parts := strings.Split(s, o.Separator)
			if len(parts) != o.Words {
				t.Fatalf("%q: %d words", s, len(parts))
			}
			digits := 0
			for _, p := range parts {
				if d := strings.TrimRight(p, "0123456789"); d != p {
					digits += len(p) - len(d)
					p = d
				}
				if o.Capitalize {
					if !unicode.IsUpper(rune(p[0])) {
						t.Fatalf("%q: %q is not capitalised", s, p)
					}
					p = strings.ToLower(p[:1]) + p[1:]
				}
				if !known[p] {
					t.Fatalf("%q: %q is not in the list", s, p)
				}
			}
			if want := map[bool]int{true: 1, false: 0}[o.AddDigit]; digits != want {
				t.Fatalf("%q: %d digits, want %d", s, digits, want)
			}
		}
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// alwaysZero makes every candidate "AAAA…", which never has a lower-case
// letter: the redraw limit ends the loop.
type alwaysZero struct{}

func (alwaysZero) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestGenerateFailures(t *testing.T) {
	t.Parallel()
	for _, o := range []Options{Defaults(), {Kind: KindPassphrase, Words: 6, Separator: "-"},
		{Kind: KindPassphrase, Words: 3, Separator: "-", AddDigit: true}} {
		if _, err := Generate(o, failingReader{}); err == nil {
			t.Errorf("%v: a failing random source was ignored", o.Kind)
		}
	}
	// The digit draws fail after the words were drawn.
	words := make([]byte, 3*4)
	if _, err := Generate(Options{Kind: KindPassphrase, Words: 3, Separator: "-", AddDigit: true}, bytes.NewReader(words)); err == nil {
		t.Error("a source that ran out before the digit position was ignored")
	}
	if _, err := Generate(Options{Kind: KindPassphrase, Words: 3, Separator: "-", AddDigit: true}, bytes.NewReader(make([]byte, 4*4))); err == nil {
		t.Error("a source that ran out before the digit was ignored")
	}
	if _, err := Generate(Options{Kind: KindChars, Length: 8, Upper: true, Lower: true}, alwaysZero{}); err == nil {
		t.Error("an endless series of candidates without a lower-case letter was not stopped")
	}
	e := &Error{Code: "x", Msg: "y"}
	if e.Error() != "y" {
		t.Error(e.Error())
	}
}

// The redraw bound's comment (and DESIGN §4.13) quotes the worst valid
// case's acceptance rate: the share of L-character candidates that contain
// every class, 2^(entropy − L·log2 N). It is lowest for 8 characters with all
// four classes and no look-alikes, at 43.7%.
func TestWorstCaseAcceptance(t *testing.T) {
	t.Parallel()
	accept := func(o Options) float64 {
		bits, err := o.Entropy()
		if err != nil {
			t.Fatal(err)
		}
		alpha, _ := o.Alphabet()
		return math.Exp2(bits - float64(o.Length)*math.Log2(float64(len(alpha))))
	}
	worst := Options{Kind: KindChars, Length: MinLength, Upper: true, Lower: true, Digits: true, Symbols: true, AvoidLookalikes: true}
	if p := accept(worst); math.Abs(p-0.437087) > 1e-6 {
		t.Fatalf("worst case accepts %.6f of candidates, want 0.437087", p)
	}
	for m := 1; m < 16; m++ {
		for _, avoid := range []bool{false, true} {
			for l := MinLength; l <= MaxLength; l++ {
				o := Options{Kind: KindChars, Length: l, Upper: m&1 != 0, Lower: m&2 != 0, Digits: m&4 != 0, Symbols: m&8 != 0, AvoidLookalikes: avoid}
				if p := accept(o); p < accept(worst)-1e-12 {
					t.Fatalf("%+v accepts %.6f, below the documented worst case", o, p)
				}
			}
		}
	}
	// 10,000 attempts all fail with probability (1−p)^10000, far below anything observable.
	if f := float64(maxAttempts) * math.Log10(1-accept(worst)); f > -2495 {
		t.Fatalf("log10 P(all attempts fail) = %.1f", f)
	}
}
